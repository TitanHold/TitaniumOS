# End-to-End OTA Update Test Design (Dev-Profile KVM Harness)

> **Status:** Proposed design — awaiting owner sign-off before implementation (tracks `Phoebe` handoff `2026-12-10-design-ota-end-to-end-test.md`).

## 1. Problem & Goal

TitaniumOS `update_engine` (patch `0002-update-engine-offutt-pinning.patch`) hard-pins `AUSERVER=https://offutt.ca/service/update2`, accepts payload URLs only under `https://offutt.ca/`, and trusts only rootfs CAs. Because production images cannot talk to a local test `offutt-server`, the full `offutt-ctl` -> `offutt-server` -> `update_engine` -> slot-switch -> reboot path has not yet been exercised end to end in `scripts/gcp/verify-kvm.py`.

Goal: Add an opt-in, **dev-profile-only** OTA test stage (`--ota-e2e`) to `scripts/gcp/verify-kvm.py` that executes a real `N -> N+1` HTTPS + PQC-verified update and slot switch inside QEMU without ever weakening `base`, `appliance`, or release builds.

## 2. Hard Isolation Guardrails (Never in `base` / Release)

1. **Profile gate:** Test CA trust and `offutt.ca` host-resolution overrides are permitted **only** when `--profile dev-autologin` **and** an explicit `--ota-test-ca <pem>` build flag are passed to `build-image.sh` (or `--no-debug` is absent).
2. **Release / `base` fail-closed check:** `build-image.sh` and `verify-kvm.py` (for non-OTA runs) assert that:
   - `/etc/hosts` contains no `offutt.ca` override in `base` or `appliance` images.
   - No test CA (`titaniumos-ota-test-ca.pem`) exists under `/etc/ssl/certs` in `base`, `appliance`, or any `-NoDebug` build.
3. **Production key isolation:** The test harness uses ephemeral dev/test Ed25519 + ML-DSA-87 + RSA-4096 keys generated under `/tmp` on the builder—never production release keys.

## 3. Image & Network Architecture

```
QEMU Guest (Image N, dev-autologin + test CA)
  |  HTTPS POST https://offutt.ca/service/update2
  |  (/etc/hosts: 10.0.2.2 offutt.ca)
  v
QEMU User-Mode NAT (10.0.2.2 -> Host 127.0.0.1:<port>)
  v
TLS Reverse Proxy / offutt-server (cert SAN: DNS:offutt.ca, signed by test CA)
  |  Serves catalog.json + N+1 CrAU payload at https://offutt.ca/payloads/...
```

- **TLS termination:** Host `verify-kvm.py` generates an ephemeral ECDSA/RSA test CA and leaf cert (`SAN=DNS:offutt.ca`), starts `offutt-server` locally, and terminates TLS on `127.0.0.1:<ephemeral_port>` (or passes `--tls-cert`/`--tls-key` if supported). QEMU guest `/etc/hosts` maps `offutt.ca` to `10.0.2.2` (or a host-forwarded port via `guestfwd`).
- **Update URL:** `https://offutt.ca/service/update2` and `public_base_url=https://offutt.ca/payloads` remain unchanged, so patch `0002` URL-pinning is exercised unmodified.

## 4. `verify-kvm.py` OTA Stage Sequence

1. **Build `N` and `N+1`:** Build dev-test image `N` (`version = V_N`) and produce a strictly newer payload `N+1` (`version = V_{N+1} > V_N`, as `update_engine` rejects equal or older targets).
2. **Publish `N+1` with `offutt-ctl`:**
   - Run `offutt-ctl publish` against the `N+1` `CrAU` payload (auto-reading metadata size, signing bound v2 Ed25519 + ML-DSA-87 + RSA-4096 signatures, emitting lowercase hex `hash_sha256` and Base64 `Offutt*` attributes).
   - Sign an unexpired freshness statement (`ttl-hours >= 24`, non-decreasing `epoch`).
3. **Boot `N` & Trigger Update:**
   - Boot image `N` in QEMU with `swtpm` and user-mode networking.
   - Record initial active slot (`rootdev -s` / `cgpt`) and `/etc/lsb-release` `CHROMEOS_RELEASE_VERSION == V_N`.
   - Trigger `update_engine_client --check_for_update --update` over serial/SSH and poll `update_engine_client --status` until `CURRENT_OP=UPDATE_STATUS_UPDATED_NEED_REBOOT`.
4. **Reboot & Assert:**
   - Reboot the QEMU guest cleanly.
   - Assert active slot flipped (`A <-> B`), `CHROMEOS_RELEASE_VERSION == V_{N+1}`, and `dm-verity` + `vboot` + `encstateful` remain healthy.
5. **Negative / Anti-Rollback Check (Optional Sub-step):**
   - Point `catalog.json` back to `V_N` (or an expired freshness statement) and assert `update_engine_client --check_for_update` refuses the downgrade/stale catalog.
