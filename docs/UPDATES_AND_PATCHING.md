# Upstream Updates, Patching Lifecycle, & CVE Monitoring — TitaniumOS

This document analyzes how **GrapheneOS** maintains cleanly rebased patches on top of AOSP, how **ChromiumOS** cuts and services OS and browser releases, and establishes concrete operational practices, external upstream import boundaries, and automated CVE/hardware monitoring pipelines for **TitaniumOS (`amd64-titanium`)** and **Offutt (`offutt.ca`)**.

---

## 1. How GrapheneOS Executes AOSP Updates & Patching

GrapheneOS treats upstream divergence as security debt. Its patching and release engineering rests on five structural disciplines:

### 1.1 Minimal Fork Surface via Repo Manifests
- `GrapheneOS/platform_manifest` forks **only** the AOSP repositories that carry hardening or privacy changes (e.g., `platform_bionic`, `platform_frameworks_base`, `platform_build_soong`, `platform_frameworks_native`, SELinux policy, SystemUI, and kernel trees) alongside standalone apps (`Vanadium`, `Auditor`, `Seedvault`, `Updater`) and libraries (`hardened_malloc`).
- Unmodified AOSP repositories track upstream commit-for-commit directly, avoiding merge conflicts on unrelated subsystems.

### 1.2 Linear Rebase Discipline (No Long-Lived Merge Commits)
- Rather than merging upstream AOSP release tags into divergent long-lived branches, GrapheneOS maintains each forked repository as a clean stack of topic commits and executes **`git rebase --onto <new-aosp-tag> <old-aosp-tag> <branch>`** whenever Google drops monthly security patches or Quarterly Platform Releases (QPRs).
- Browser hardening (**`Vanadium`**) is decoupled from the OS platform tree: it is maintained as an ordered patch series rebased rapidly onto upstream Chromium Stable tags (`<major>.0.<branch>.<patch>`), built independently, and packaged as browser/WebView prebuilts (`platform_external_vanadium`) so 0-day Chromium fixes ship without waiting for a full OS rebase.

### 1.3 Handling AOSP Quarterly Drops vs. Monthly Security Patches
- Following Google's shift toward publishing AOSP source drops primarily on Quarterly Platform Releases (with monthly Android Security Bulletin fixes provided early to OEMs under temporary embargo before public source drops), GrapheneOS:
  1. Ships **Security Preview** releases containing urgent monthly security patches immediately when available, keeping hardening parity intact ahead of full QPR ports.
  2. Backports critical CVE fixes onto the current base branch whenever a major AOSP version or QPR rebase requires multi-day porting.

### 1.4 Cryptographically Pinned Manifests & Reproducibility
- For each production release, GrapheneOS generates a commit-pinned manifest via **`repo manifest -r`** (locking every unmodified and forked repository to exact Git object hashes) and signs the manifest tag with its SSH release signing key (`git verify-tag` with `gpg.ssh.allowedSignersFile`).
- Verifying that single manifest tag authenticates the exact source state of the entire OS tree. Reproducible build inputs (`BUILD_DATETIME`, `BUILD_NUMBER`) isolate build artifacts from release signing (`script/generate-release.sh`).

### 1.5 Staged Channel Promotion & Future-Upgrade Gate
Updates promote sequentially through **`testing` -> `Alpha` -> `Beta` -> `Stable`**:
1. Developers validate new builds on internal `testing` devices.
2. **Future-Upgrade Verification Gate**: Before promoting a candidate to public Beta/Stable, maintainers build and flash a synthetic next release (`N+1`) onto `testing` over the candidate build (`N`) to guarantee OTA client, A/B slot, key pinning, or partition changes never strand devices on an un-upgradable image.
3. Both **full** and **delta** OTA packages ship alongside `update_engine` signature verification and strict **anti-rollback** protection: `update_engine` refuses any target version that is not strictly newer than the running version, and payload signatures are bound to the target version, channel and board. Moving to a channel whose latest build is older than the running one therefore waits until that channel catches up.

---

## 2. How ChromiumOS Cuts & Services Updates

ChromiumOS (`amd64-generic`) operates on a continuous Gentoo/Portage-backed integration pipeline paired with Google Chrome's release schedule.

### 2.1 Dual-Track Version Integration (`CHROMEOS_LKGM` & `chromeos-chrome`)
- **Platform + Gentoo Userspace (`chromiumos/overlays/*`, `platform2`)**: Built via Portage ebuilds inside `cros_sdk`.
- **Chromium Browser (`chromeos-base/chromeos-chrome`)**: Developed in `chromium/src`, continuously tested against ChromiumOS via **`CHROMEOS_LKGM`** (Last Known Good Manifest) and automated PUpr/uprev CLs that advance the browser pin in `chromiumos-overlay`.
- Both share the **4-week Chrome milestone** cadence alongside asynchronous **Stable security refreshes** whenever V8/Blink/PDFium CVEs or exploited zero-days land upstream.

### 2.2 Upstream Branch & Tag Taxonomy (`chromiumos/manifest`)

| Upstream Track | Manifest Branch / Tag Pattern | Cadence | Security Posture |
| :--- | :--- | :--- | :--- |
| **Canary** | `main` (`CHROMEOS_LKGM` continuous snapshots) | ~6 hours | Bleeding edge; unsuited for production pinning |
| **Dev** | `main` (weekly promoted checkpoints) | Weekly | New platform features + early regressions |
| **Beta** | `release-R<CHROME_MAJOR>-<PLATFORM_MAJOR>.B` | ~Weekly | Release-branch stabilization ahead of Stable |
| **Stable** | `release-R<CHROME_MAJOR>-<PLATFORM_MAJOR>.B` (tags: `stabilize-<PLATFORM_MAJOR>.<PLATFORM_MINOR>.B`) | Milestone every 4w; security refreshes ~1–2w / ad-hoc 0-days | **Target upstream baseline for TitaniumOS** |
| **LTC / LTS** | Cut from Stable every 6 months (every 6th milestone) | Security backports every ~2 weeks | Enterprise stability; receives *selected* security backports only (trails new Chromium hardening/PQC defaults) |
| **Kernels** | `release-R<M>-<P>.B-chromeos-<KVER>` (e.g., `6.6` LTS) | Tracks upstream Linux LTS point releases + ChromeOS security cherry-picks | Inherits Greg KH stable LTS fixes + ChromiumOS hardware/LSM picks |

### 2.3 Four Vulnerability Streams Inside an `amd64-titanium` Build
Every shipped TitaniumOS image is a composite of four distinct upstream vulnerability streams:
1. **Chromium / Blink / V8 / PDFium / BoringSSL** (`chromeos-chrome`)
2. **Linux LTS Kernel, Early Microcode, & Firmware** (`sys-kernel/chromeos-kernel-6_6` + [titaniumos-amd64-hardening.config](../kernel/configs/titaniumos-amd64-hardening.config) + [titaniumos-amd64-hardware.config](../kernel/configs/titaniumos-amd64-hardware.config), `sys-firmware/intel-ucode-firmware`, curated `sys-kernel/linux-firmware`)
3. **Gentoo & ChromiumOS Userspace** (`portage-stable` & `chromiumos-overlay`: `platform2`, `vboot_reference`, `mesa-reven`, `alsa-ucm-conf`, `crosvm`, `openssl`, `glibc`, `nftables`, `chrony`, `usbguard`, `shill`)
4. **TitaniumOS & Offutt Ecosystem Components** (`GrapheneOS/hardened_malloc`, Rust crates in `Offutt/Cargo.lock`, GitHub Actions CI workflows)

---

## 3. Best Practices for Keeping TitaniumOS Updated & Patched

```mermaid
flowchart LR
    M["Upstream CVE & Release Feeds"] -->|"Daily triage & Kconfig filter"| B["Rebase on release-R* / stabilize-*"]
    B -->|"DRY_RUN apply-patches.sh + verify-repo.py"| C["canary (CI + Nightly Verification)"]
    C -->|"Hardware boot + N+1 future-upgrade gate"| A["alpha (Offutt Signed Full + Delta)"]
    A -->|"Soak window (4-72h)"| BT["beta (Public Testing)"]
    BT -->|"offutt-ctl publish --rollout-pct 25->100"| S["stable (+ --min-version floor)"]
```

### 3.1 Track ChromiumOS Stable Branches with Commit-Pinned Manifests
- **Pin to `release-R<M>-<P>.B` / `stabilize-*.B`**, **not** `main` (too volatile for patch maintenance) and **not** LTS-only (LTS omits non-selected hardening improvements, BoringSSL PQC updates, and compiler mitigations).
- For every release candidate cut from upstream ChromiumOS, capture an immutable commit-hash snapshot (matching GrapheneOS's `repo manifest -r` model):
  ```bash
  mkdir -p manifests/releases
  repo manifest -r -o "manifests/releases/titaniumos-${VERSION}.xml"
  git tag -s "v${VERSION}" -m "TitaniumOS ${VERSION} (ChromiumOS ${CROS_BRANCH})"
  ```
- Keep `hardened_malloc` pinned to an audited full commit SHA (`caa826e2fa07c731d599dc47ed1814b5c08cdd97` in [manifests/local_manifest.xml](../manifests/local_manifest.xml)) rather than unverified floating HEAD.

### 3.2 Overlay-First Architecture & Minimal Atomic Patch Queue
- **Never patch upstream code where Portage, sysctl, Kconfig, or policy JSON suffices.** All exclusions (`package.mask`, `make.defaults`, `profiles/appliance`), hardware/hardening Kconfigs, `nftables` rules, `usbguard`, `chrony`, and Chromium policies live inside `overlay-amd64-titanium/`, `kernel/`, and `gn/`.
- Keep [patches/chromiumos/SERIES](../patches/chromiumos/SERIES) strictly limited to minimal behavioral diffs (`0001`–`0013`, 13 ordered patches across `platform2`, `chromium/src`, `minigbm`, `mesa-reven`, and `vboot_reference`):
  - `src/platform2`: `0001-oobe-local-offline-accounts.patch`, `0002-update-engine-offutt-pinning.patch`, `0003-disable-telemetry-metrics-rlz.patch`, `0005-degoogle-captive-portal-and-time.patch`, `0008-titaniumos-autologin-session.patch`, `0009-cros-disks-optional-smbfs-helper.patch`, `0010-vm-tools-concierge-hardening.patch`, `0012-libhwsec-tpm2-uefi-current-user-pcr11.patch`
  - `src/third_party/chromium/src`: `0004-chromium-vanadium-hardening.patch`, `0013-chromium-local-oobe-identity.patch`
  - `src/platform/minigbm`: `0006-minigbm-hyperv-simpledrm.patch`
  - `src/third_party/mesa-reven`: `0007-mesa-reven-dmabuf-mmap.patch`
  - `src/platform/vboot_reference`: `0011-vboot-tpm2-uefi-nvread-authread.patch`
  1. Maintain clean patch branches in each patched tree (`platform2`, `chromium/src`, `minigbm`, `mesa-reven`, `vboot_reference`).
  2. When rebasing onto a new `stabilize-*` tag or 4-week milestone:
     ```bash
     git -C src/platform2 rebase --onto "${NEW_TAG}" "${OLD_TAG}" titaniumos-platform2
     git -C src/platform2 format-patch -N --no-numbered "${NEW_TAG}..titaniumos-platform2"
     ```
  3. Immediately run the pre-build gates before invoking `cros_sdk` (`apply-patches.sh` skips optional checkouts `chromium/src`, `minigbm`, `mesa-reven`, and `vboot_reference` unless `REQUIRE_*_SRC=true`):
     ```bash
     DRY_RUN=true ./scripts/apply-patches.sh /path/to/chromiumos
     python3 ./scripts/verify-repo.py
     bash ./scripts/run-tests.sh --strict --fuzz-seconds 0
     ```
- Audit [gn/chromium-titanium.args](../gn/chromium-titanium.args) and managed policy schemas on every major milestone jump (`R<M>` -> `R<M+1>`) for deprecated, renamed, or newly added dangerous browser features (e.g., new AI/WebNN/USB/telemetry GN flags).

### 3.3 Decouple Urgent Browser 0-Day Uprevs from Milestone Rebases
- Chromium exploits account for the majority of desktop 0-days. When upstream Chrome Releases ships an urgent security refresh:
  1. Advance only the `chromeos-chrome` ebuild / `stabilize-*` patch point on the active `release-R<M>-<P>.B` branch rather than attempting an untested 4-week milestone jump.
  2. Because TitaniumOS strips V8 JIT (`DefaultJavaScriptJitSetting = 2`), PDFium V8/XFA, NaCl, and default extensions, many upstream V8 JIT/PDFium CVEs have reduced or zero exploitability in default posture — but browser patches must still ship rapidly because untrusted renderer JS/WASM/WebRTC/Blink parsers remain reachable.

### 3.4 Staged Offutt Promotion, Anti-Rollback, & Anti-Freeze Heartbeat
Promote images across TitaniumOS's four canonical Offutt channels (`canary` -> `alpha` -> `beta` -> `stable`):

1. **`canary` (Automated Gate)**: Triggered on rebase commits; must pass `verify-repo.py`, `run-tests.sh --strict`, `DRY_RUN=true apply-patches.sh`, and `build-image.sh` with `--enable-rootfs-verification` + `verify-kvm.py --test-verity-tamper`.
2. **`alpha` (Hardware + Future-Upgrade Gate)**:
   - Boot-test on reference `amd64-generic` / `amd64-titanium` hardware (verifying UEFI Secure Boot `PK`/`KEK`/`db`, `dmsetup status vroot`, `nftables`, `usbguard`, `chrony` NTS, and PQC TLS `X25519MLKEM768`).
   - Run **GrapheneOS's future-upgrade test**: publish candidate `YYYY.MM.DD.RR` to `alpha`, then publish a synthetic test payload `YYYY.MM.DD.(RR+1)` to a private `canary`/`alpha` host and confirm `update_engine` passes Offutt hybrid **Ed25519 + ML-DSA-87 + RSA-4096** signature validation (on-device `update_engine` verifies streamed payload bytes against both `hash_sha256` and the ML-DSA-87-signed **SHA-512** digest `OffuttSha512`) and reboots cleanly into the inactive slot.
3. **`beta` (Public Soak)**: Hold for `24–72 hours` on routine updates (compressed to `4–12 hours` for P0 actively exploited 0-days).
4. **`stable` (Ramp & Rollback Floor)**:
   - Publish full + delta updates (`offutt-ctl publish --delta-from <PREV_VER>`) with staged rollouts (`--rollout-pct 25` -> `--rollout-pct 100`).
   - After any P0/P1 vulnerability fix (especially OTA, kernel LPE, or renderer escape CVEs), advance **`--min-version <FIXED_VERSION>`** so compromised mirrors cannot downgrade devices to vulnerable builds.
5. **Catalog Anti-Freeze Heartbeat (`expires_at`)**:
   - Because `offutt-server` fails closed with HTTP `503` whenever `catalog.json` `expires_at` passes (default `--ttl-hours 168`), and devices refuse any response whose offline-signed freshness statement has expired, **run `offutt-ctl refresh-catalog` on the air-gapped signing host every `72–96 hours`** even if no new OS build is cut (it bumps the epoch and sets a new expiry), upload the refreshed `catalog.json`, and run `sudo systemctl reload offutt-server` (`SIGHUP`). Verify `/healthz` returns `200` and verify signatures offline with `offutt-ctl verify-catalog`.

### 3.5 Severity & Response SLA Matrix

| Priority | Trigger Examples | Triage SLA | `alpha` Target | `stable` Target | Post-Fix Action |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **P0 (Critical / Active Exploit)** | CISA KEV or in-the-wild Chromium 0-day; Linux kernel local/remote RCE or sandbox escape; `update_engine` / Offutt / crypto signature flaw | `< 4 hours` | `< 12 hours` | `24–48 hours` | Bump Offutt `--min-version` to patched release; rotate keys immediately if key compromise suspected |
| **P1 (High)** | Scheduled Chrome Stable security update; affected Linux LTS CVE in enabled `amd64-titanium` config/driver; High/Critical Gentoo GLSA (`openssl`, `glibc`, `crosvm`, `nftables`, `mesa-reven`); RustSec advisory on `Offutt` | `< 24 hours` | `24–48 hours` | `3–5 days` | Emit delta payload (`--delta-from`) for rapid fleet uptake; review `--min-version` |
| **P2 (Routine / Milestone)** | Medium/Low CVEs; 4-week ChromiumOS milestone rebase (`R<M>` -> `R<M+1>`); `hardened_malloc` minor updates; firmware/microcode or non-urgent toolchain bumps | Weekly | Next milestone window | After 48–72h Beta soak | Audit [gn/chromium-titanium.args](../gn/chromium-titanium.args), policies, [hardware-baseline.json](../scripts/hardware-baseline.json), and `EXCLUSIONS.md` for new upstream subsystems |

### 3.6 Tracked Public ChromiumOS Forks & Strict Import Boundaries

TitaniumOS tracks selected public ChromiumOS overlays and x86_64 hardware patchsets in [scripts/upstream-sources.json](../scripts/upstream-sources.json) to spot upstream hardware enablement regressions, Mesa/firmware updates, and Linux audio/HID fixes without adopting external fork policies or binaries wholesale:

| Registry ID | Upstream Repository | Category | Polling | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `overlay-reven` | `chromiumos/overlays/board-overlays` (`overlay-reven`) | `board-overlay` | `true` (`gitiles-json`) | Canonical ChromiumOS x86_64 generic PC/VM hardware enablement reference (`mesa-reven`, firmware, drivers) |
| `openFyde` | `openFyde/overlay-amd64-openfyde` | `chromiumos-fork` | `true` (`atom`) | Active open-source ChromiumOS amd64 PC overlay and kernel/firmware integration patterns |
| `Brunch` | `sebanc/brunch` | `chromiumos-fork` | `true` (`atom`) | x86_64 ChromeOS hardware compatibility patches, audio/touch/Wi-Fi quirks, and kernel configs |
| `ThoriumOS` | `Alex313031/ThoriumOS` | `chromiumos-fork` | `true` (`atom`) | ChromiumOS derivative tracking Chromium/kernel build and overlay changes |
| `JemaOS` | `JemaTechnology/openjema` | `chromiumos-fork` | `true` (`atom`) | Open-source ChromiumOS derivative targeting generic x86_64 hardware |
| `linux-surface` | `linux-surface/linux-surface` | `kernel-hardware` | `true` (`atom`) | Upstream Linux kernel patches for Surface ACPI/IPTS/touch/HID hardware |
| `chromebook-linux-audio` | `WeirdTreeThing/chromebook-linux-audio` | `audio-hardware` | `true` (`atom`) | SOF/ALSA/UCM topology and quirk fixes for Intel/AMD audio codecs |
| `eupnea-project` | `eupnea-linux/eupnea-os` | `chromiumos-fork` | `false` (`archived`) | Archived/discontinued project; retained in registry for historical reference only |
| `WayneOS` | `Alex313031/wayne-os` | `chromiumos-fork` | `false` (`archived`) | Archived legacy ChromiumOS fork; retained in registry with polling disabled |

Any hardware or driver pattern evaluated from these external upstreams is subject to **non-negotiable import boundaries**:
1. **Strict Licensing Boundary**: Never import GPL-3.0 initramfs builders, DKMS frameworks, Widevine/Google proprietary blobs, or unredistributable firmware. Imported/overridden packages must remain clean open-source builds (e.g., BSD-3-Clause `alsa-ucm-conf`, MIT/LGPL-3/SGI-B-2.0 `mesa-reven`, curated redistributable `linux-firmware` subset without BT/camera firmware).
2. **`dm-verity` & `kCFI` Integrity Boundary**: Never import boot scripts, initramfs hooks, or kernel config fragments that weaken `--enable-rootfs-verification`, `dm_verity.error_behavior=eio`, non-permissive `kCFI` (`CONFIG_CFI_CLANG=y`, `# CONFIG_CFI_PERMISSIVE is not set`), `CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y`, `CONFIG_MODULE_SIG_FORCE=y`, or Tier 1/Tier 2 kernel exclusions (`CONFIG_BT`, `CONFIG_USB4`, `CONFIG_USB_VIDEO_CLASS`, `CONFIG_STAGING`, `CONFIG_DEBUG_FS`).

---

## 4. Upstream Monitoring for CVEs & Fixes

Machine-readable feeds and exclusion/baseline inventories are declared in [scripts/upstream-sources.json](../scripts/upstream-sources.json) and [scripts/hardware-baseline.json](../scripts/hardware-baseline.json), and exercised daily by [.github/workflows/upstream-monitor.yml](../.github/workflows/upstream-monitor.yml) (plus unit contract tests in `tests/unit/test_upstream_monitor.py`).

### 4.1 Canonical Upstream Feeds (`scripts/upstream-sources.json`)

The registry defines 14 active `cvefeeds` across core browser/OS, kernel, firmware, CPU microcode, hardware vendor CNAs, graphics, and hardening streams:

| Ecosystem Stream | Feed IDs in `scripts/upstream-sources.json` | Machine-Readable Sources | What Is Monitored |
| :--- | :--- | :--- | :--- |
| **Chrome & ChromeOS Releases** | `chromeos-chromiumdash`, `chrome-releases-atom` | • `https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=ChromeOS&num=10`<br>• `https://chromereleases.googleblog.com/feeds/posts/default` | New `Stable` ChromeOS milestones/versions, security patch lists, CVE IDs, and exploited-in-the-wild advisories |
| **Linux Kernel CVEs** | `linux-cna-vulns-git`, `linux-cve-announce-atom` | • `https://git.kernel.org/pub/scm/linux/security/vulns.git` (`cve/published/<year>/CVE-*.json`)<br>• `https://lore.kernel.org/linux-cve-announce/new.atom` | CVE JSON entries with `programFiles`, introducing commits, and exact per-branch fix commits (`6.6.x` LTS) |
| **Firmware & Microcode** | `linux-firmware-atom`, `linux-firmware-osv`, `intel-microcode-atom` | • `https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/atom/?h=main`<br>• `https://api.osv.dev/v1/querybatch` (`package: linux-firmware`, `ecosystem: Linux`)<br>• `https://github.com/intel/Intel-Linux-Processor-Microcode-Data-Files/releases.atom` | Curated Wi-Fi/NIC/GPU/DSP firmware updates, OSV `linux-firmware` advisories, and Intel CPU microcode drops |
| **Hardware Vendor CNAs** | `cvelistv5-hardware-cnas` | • `https://github.com/CVEProject/cvelistV5` (monitoring `intel`, `amd`, `nvidia`, `realtek`, `mediatek`, `qualcomm`, `broadcom`) | Silicon, chipset, NIC, GPU, and Wi-Fi vendor CNA disclosures affecting bare-metal `amd64-titanium` hardware |
| **Graphics & Gentoo Userspace** | `mesa-releases-atom`, `gentoo-glsa-rss`, `github-advisory-db` | • `https://gitlab.freedesktop.org/mesa/mesa/-/tags?format=atom`<br>• `https://security.gentoo.org/glsa/feed.rss`<br>• `https://api.github.com/advisories?per_page=20` | `mesa-reven` upstream tags, Gentoo GLSAs (`equery-amd64-titanium list '*'`), and ecosystem advisories |
| **Cross-Ecosystem KEV & Hardening** | `cisa-kev`, `vanadium-releases-atom`, `hardened-malloc-releases-atom` | • `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`<br>• `https://github.com/GrapheneOS/Vanadium/releases.atom`<br>• `https://github.com/GrapheneOS/hardened_malloc/releases.atom` | Active exploitation deadlines, Vanadium browser hardening updates, and `hardened_malloc` releases |
| **Offutt Rust Workspace** | *(In `TitanHold/Offutt`)* | • GitHub Dependabot (`TitanHold/Offutt`)<br>• `cargo audit` / `cargo deny check advisories` (RustSec) | Advisories against `fips204`, `ed25519-dalek`, `rsa`, `axum`, `tokio`, `quick-xml`, and `Cargo.lock` |

### 4.2 Hardware Baseline & Kconfig-Aware Filtering (`scripts/hardware-baseline.json`)

[scripts/hardware-baseline.json](../scripts/hardware-baseline.json) captures the audited `amd64-titanium` R161 (`2026.12.08.1`) `ROOT-A` and Linux `6.6.156` hardware inventory:
- **Kernel & Signed Modules**: `sys-kernel/chromeos-kernel-6_6` (`chromiumos-x86_64-generic` splitconfig + `hardening`, `hardware`, and `hyperv` fragments), `446` PKCS#7-signed `*.ko.gz` modules (`0` unsigned), `module_sig_force: true`, `module_sig_hash: "sha512"`.
- **Microcode, Firmware, Graphics, & Audio**: `151` Intel + `5` AMD embedded microcode files, `695` curated `linux-firmware` files across `189` top-level entries, `media-libs/mesa-reven` (`10` DRI drivers + `2` Vulkan ICDs), and BSD-3-Clause `media-libs/alsa-ucm-conf` UCM2 suites.
- **Triage Prefix Lists & Reven Diff Summary**: `188` `enabled_driver_prefixes`, `31` `excluded_kernel_prefixes` (matching `scripts/upstream-sources.json`), and `r161_reven_audit_summary` (`248` `generic` vs `reven` 6.6 Kconfig diffs and `47` key symbol comparisons).

Because NVD feeds lack file granularity, **always prefer `linux/security/vulns.git`**. TitaniumOS compiles out huge kernel surfaces (`CONFIG_IA32_EMULATION`, `CONFIG_COMPAT`, `CONFIG_IO_URING`, `CONFIG_USERFAULTFD`, `CONFIG_KPROBES`, `CONFIG_FTRACE`, `CONFIG_DEBUG_FS`, `CONFIG_NTFS3_FS`, `CONFIG_CIFS`, `CONFIG_BT`, `CONFIG_USB4`, `CONFIG_USB_VIDEO_CLASS`, `CONFIG_FIREWIRE`, `CONFIG_NFS_FS`, `CONFIG_BTRFS_FS`, `CONFIG_XFS_FS`, legacy crypto ciphers). Intersecting a CVE's `programFiles` against `excluded_kernel_prefixes` eliminates false-positive noise, while matching against `enabled_driver_prefixes` flags relevant hardware driver hits with `[HW-BASELINE]`:

```bash
# Inside a local clone of https://git.kernel.org/pub/scm/linux/security/vulns.git:
git pull --ff-only
python3 - <<'PY'
import glob, json

reg = json.load(open("scripts/upstream-sources.json"))
baseline = json.load(open("scripts/hardware-baseline.json"))
excluded = tuple(set(reg["excluded_kernel_prefixes"]) | set(baseline["excluded_kernel_prefixes"]))
enabled = tuple(baseline["enabled_driver_prefixes"])

for path in sorted(glob.glob("cve/published/2026/CVE-*.json"))[-50:]:
    data = json.load(open(path))
    cve = data["cveMetadata"]["cveId"]
    affected = data.get("containers", {}).get("cna", {}).get("affected", [])
    files = [f for a in affected for f in a.get("programFiles", [])]
    if files and all(f.startswith(excluded) for f in files):
        continue  # Compiled out or blacklisted in amd64-titanium
    tag = "[HW-BASELINE] " if any(f.startswith(enabled) for f in files) else ""
    print(f"{tag}{cve}: {files[:5]}")
PY
```

For accurate full-build filtering, cross-reference `programFiles` against the exact object files (`*.o`) emitted in the `amd64-titanium` kernel build directory (`find "${KBUILD_OUT}" -name '*.o'`).

#### Match Gentoo GLSAs & Rust Advisories Against Board Artifacts
```bash
# Export Portage SBOM from cros_sdk build sysroot:
equery-amd64-titanium list '*' > titaniumos-sbom.txt

# Audit Offutt pure-Rust dependencies against RustSec:
(cd /path/to/Offutt && cargo audit && cargo deny check advisories)
```

### 4.3 Automated Monitoring Workflow (`.github/workflows/upstream-monitor.yml`)
[.github/workflows/upstream-monitor.yml](../.github/workflows/upstream-monitor.yml) runs daily on schedule (`17 5 * * *`, `05:17 UTC`) and via `workflow_dispatch`:
1. Validates [scripts/upstream-sources.json](../scripts/upstream-sources.json) schema (`schema_version == 1`), verifies all 7 active and 2 archived (`poll=false`) `upstreams`, verifies all 14 required `cvefeeds`, and asserts HTTPS-only URLs.
2. Polls every active upstream fork/repo and all 14 CVE/firmware/microcode/hardware-CNA/graphics/hardening feeds.
3. Clones `linux/security/vulns.git` (sparse checkout for the current year), filters recent CVEs against `excluded_kernel_prefixes`, and tags CVEs matching `enabled_driver_prefixes` in [scripts/hardware-baseline.json](../scripts/hardware-baseline.json) with `[HW-BASELINE]`.
4. Publishes a Markdown triage summary (HTML/Markdown-escaped) to `GITHUB_STEP_SUMMARY`, scanning both `{year - 1}` and `{year}` kernel CVE trees in January and capping HTTP feed reads at 2 MiB.
5. Companion `.github/workflows/codeql.yml` performs CodeQL scanning across `python`, `rust` (`crates/titanium-entd`), and `actions` with least-privilege job-level `permissions:`, and `.github/workflows/ci.yml` runs a least-privilege SHA-pinned `zizmor` workflow security audit job (`online-audits: false`, `strict-collection: true`).

---

## Summary Checklist for Release Operators

- [ ] New ChromiumOS Stable `stabilize-*` tag, Chrome security release, or `[HW-BASELINE]` kernel/firmware/microcode advisory triaged within SLA.
- [ ] `patches/chromiumos/SERIES` (`0001`–`0013`) cleanly rebased via `git rebase --onto` (no dirty merge commits); no external GPL-3.0 blobs or `dm-verity`/`kCFI` relaxations introduced.
- [ ] `DRY_RUN=true ./scripts/apply-patches.sh` + `python3 ./scripts/verify-repo.py` + `bash ./scripts/run-tests.sh --strict --fuzz-seconds 0` passed cleanly.
- [ ] Build executed via `build-image.sh` with mandatory `--enable-rootfs-verification` (`dm_verity.error_behavior=eio`), and verified via `verify-kvm.py --swtpm --test-verity-tamper` (0 unsigned `*.ko.gz` modules, 10/10 `hardened_malloc` daemons active).
- [ ] Release manifest snapshotted (`repo manifest -r`) and signed alongside `v<VERSION>` tag.
- [ ] Synthetic `N+1` future-upgrade gate passed on `alpha` before promoting to `beta`/`stable`.
- [ ] Offutt signed with offline Ed25519 + ML-DSA-87 + RSA-4096 keys; `--min-version` raised after critical CVE fixes; `catalog.json` heartbeat refreshed every 72–96h.
