# End-to-End OTA Update Test Design (Dev-Profile KVM Harness)

> **Status:** Proposed design, revision 2 (2026-12-11). Awaiting owner sign-off before implementation. Tracks the `Phoebe` handoff `2026-12-10-design-ota-end-to-end-test.md`. Revision 2 addresses review `reviews/2026/2026-12-11-ota-e2e-test-design.md`: the CA trust store path, TLS termination, port 443, and the gate logic.

## 1. Problem & Goal

TitaniumOS `update_engine` (patch `0002-update-engine-offutt-pinning.patch`) hard-pins `AUSERVER=https://offutt.ca/service/update2`. It accepts payload URLs only under `https://offutt.ca/` and trusts only the CA certificates in `kCACertificatesPath = /usr/share/chromeos-ca-certificates` (upstream default, unchanged by patch `0002`). Production images therefore cannot talk to a local test `offutt-server`, so the full `offutt-ctl` -> `offutt-server` -> `update_engine` -> slot-switch -> reboot path has not yet run end to end in `scripts/gcp/verify-kvm.py`.

Goal: add an opt-in, **dev-profile-only** OTA test stage (`--ota-e2e`) to `scripts/gcp/verify-kvm.py`. It runs a real `N -> N+1` update over HTTPS with PQC verification, then a slot switch, inside QEMU, without weakening `base`, `appliance` or release builds.

## 2. Hard Isolation Guardrails (Never in `base` / Release)

1. **Profile gate:** the test CA and the `offutt.ca` host override are installed **only** when all three hold: `--profile dev-autologin`, an explicit `--ota-test-ca <pem>` passed to `build-image.sh`, and **no** `--no-debug`. If `--ota-test-ca` is combined with any other profile or with `--no-debug`, `build-image.sh` exits non-zero before building.
2. **Fail-closed check for release, `base` and `appliance`:** `build-image.sh` (after building) and `verify-kvm.py` (on every non-OTA run) mount the root filesystem read-only and assert:
   - `/usr/share/chromeos-ca-certificates/` contains no certificate whose subject or SHA-256 fingerprint matches the test CA (`CN=TitaniumOS OTA Test CA`), and no hash link pointing at one. This is the store `update_engine` uses; `/etc/ssl/certs` is checked too, for defence in depth.
   - `/etc/hosts` contains no `offutt.ca` entry.
   - **Implemented (2026-12-11):** `scripts/check-ota-test-ca.py --rootfs <mounted root>` runs this check: test CA common name or `--fingerprint` in either CA store, including hash symlinks resolved inside the image, PEM bundles and DER files; and `offutt.ca` / `*.offutt.ca` in `/etc/hosts`. `scripts/verify-repo.py` also refuses any committed overlay file that carries the test CA, an `ota-test-ca` file name, or a hosts-style `offutt.ca` mapping. `verify-kvm.py` runs the rootfs check on the built image's ROOT-A and fails the KVM gate unless it reports `rootfs_ota_test_overrides=NONE`; the first builder run after this change exercises it. Still to do: the `--ota-test-ca` build gate and the dev-only package that installs the test CA and hosts entry, which need builder runs to validate.
3. **Production key isolation:** the harness uses ephemeral dev/test Ed25519 + ML-DSA-87 + RSA-4096 keys, plus the test CA and leaf keys, generated under a `mktemp -d` directory on the builder (mode 0700) and deleted on exit. It never touches production release keys.

## 3. Image & Network Architecture

```
QEMU guest (image N, dev-autologin + test CA in /usr/share/chromeos-ca-certificates)
  |  HTTPS https://offutt.ca/service/update2          (port 443, from the pinned URL)
  |  /etc/hosts: 10.0.2.100 offutt.ca
  v
QEMU user-mode net: guestfwd=tcp:10.0.2.100:443-tcp:127.0.0.1:<tls_port>
  v
Builder: TLS terminator on 127.0.0.1:<tls_port> (leaf SAN=DNS:offutt.ca, signed by test CA)
  v
Builder: offutt-server (plain HTTP) on 127.0.0.1:<http_port>
           serves /service/update2, catalog and the N+1 CrAU payload under /payloads/
```

- **Guest networking:** `launch_qemu()` currently starts QEMU with no network device. The OTA stage adds `-netdev user,id=n0,restrict=on,guestfwd=tcp:10.0.2.100:443-tcp:127.0.0.1:<tls_port>` and `-device virtio-net-pci,netdev=n0`. `restrict=on` blocks all other guest egress, and the forward gives the guest port 443 without the builder binding a privileged port. The other stages keep running with no NIC.
- **Name resolution:** the dev-test image adds `10.0.2.100 offutt.ca` to `/etc/hosts` at build time (the rootfs is verity-protected, so it cannot be changed at run time). The stage first asserts that `/etc/nsswitch.conf` lists `files` before `dns` for `hosts`, so `update_engine`'s libcurl uses the override.
- **TLS termination:** `offutt-server` has no TLS listener (no TLS options in `crates/offutt-server/src/{main,config}.rs`). The harness therefore runs a small TLS terminator that it owns: a Python `ssl` reverse proxy shipped in `scripts/gcp/`, stdlib only. It presents the ephemeral leaf and forwards to `offutt-server` on loopback. Its key lives in the harness temp directory.
- **Implemented (2026-12-11):** `scripts/gcp/ota_tls_proxy.py` provides `make-pki` (ephemeral P-256 test CA `CN=TitaniumOS OTA Test CA` and a `DNS:offutt.ca` leaf; keys 0600 in a 0700 directory) and `serve` (TLS 1.2+ terminator that refuses non-loopback listen or upstream addresses). `tests/unit/test_ota_tls_proxy.py` checks a real HTTPS round trip for `offutt.ca`, rejection of other host names and of clients that do not trust the test CA, and that `check-ota-test-ca.py` detects this CA.
- **Update URL:** `https://offutt.ca/service/update2` and `public_base_url=https://offutt.ca/payloads` stay unchanged, so patch `0002`'s URL pinning is exercised unmodified.

## 4. `verify-kvm.py` OTA Stage Sequence

1. **Build `N` and `N+1`:** build dev-test image `N` (`version = V_N`) and a strictly newer payload `N+1` (`V_{N+1} > V_N`; `update_engine` rejects equal or older targets, patch `0002` lines 557-572).
2. **Publish `N+1` with `offutt-ctl`:**
   - Run `offutt-ctl publish` on the `N+1` CrAU payload. It reads the metadata size, signs the bound v2 Ed25519 + ML-DSA-87 + RSA-4096 signatures, and emits lowercase hex `hash_sha256` and the Base64 `Offutt*` attributes.
   - Sign an unexpired freshness statement (`ttl-hours >= 24`) with epoch `E1`.
3. **Boot `N` and trigger the update:**
   - Boot image `N` in QEMU with `swtpm` and the restricted user-mode NIC above.
   - Record the active slot (`rootdev -s` / `cgpt`) and check `/etc/lsb-release` `CHROMEOS_RELEASE_VERSION == V_N`.
   - Run `update_engine_client --check_for_update --update` over serial and poll `update_engine_client --status` until `CURRENT_OP=UPDATE_STATUS_UPDATED_NEED_REBOOT`.
4. **Reboot and assert:**
   - Reboot the guest cleanly.
   - Assert that the active slot flipped (`A <-> B`), that `CHROMEOS_RELEASE_VERSION == V_{N+1}`, and that `dm-verity`, `vboot` and `encstateful` are healthy.
   - Assert that the `update_engine` pref `offutt-max-catalog-epoch` is `E1` and survived the reboot.
5. **Negative checks (required):** each must end in a refused update, with the slot and version unchanged:
   - **Downgrade:** serve a catalog whose target is `V_N` (signed, fresh, epoch `E1`).
   - **Expired freshness:** a valid `N+2` catalog with an expired freshness statement.
   - **Epoch rollback:** a valid `N+2` catalog with a freshness epoch `< E1`.
   - **Relabelled payload:** the `N+1` payload with its catalog entry changed to another channel or board. The bound v2 signature must fail.
   - **SHA-512 mismatch** (once the device-side SHA-512 check from gap-list F6 lands): a payload whose SHA-256 matches but whose signed SHA-512 does not.

## 5. Out of Scope

- No production keys, no `offutt.ca` DNS changes and no public payloads (see Phoebe `knowledge/decisions/nothing-public-until-the-end.md`).
- Delta payloads. The first version tests full payloads only; delta comes after the stage is stable.
