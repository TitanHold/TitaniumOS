# Upstream Updates, Patching Lifecycle, & CVE Monitoring — TitaniumOS

This document analyzes how **GrapheneOS** maintains cleanly rebased patches on top of AOSP, how **ChromiumOS** cuts and services OS and browser releases, and establishes concrete operational practices and upstream CVE monitoring pipelines for **TitaniumOS (`amd64-titanium`)** and **Offutt (`offutt.ca`)**.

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
3. Both **full** and **delta** OTA packages ship alongside `update_engine` signature verification and strict **anti-rollback** protection (downgrades are refused unless explicitly signed with a special downgrade path).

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
2. **Linux LTS Kernel** (`sys-kernel/chromeos-kernel-6_6` + [titaniumos-amd64-hardening.config](../kernel/configs/titaniumos-amd64-hardening.config))
3. **Gentoo & ChromiumOS Userspace** (`portage-stable` & `chromiumos-overlay`: `platform2`, `crosvm`, `openssl`, `glibc`, `nftables`, `chrony`, `usbguard`, `shill`)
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
- Keep `hardened_malloc` pinned to a stable release branch (`revision="13"` in [manifests/local_manifest.xml](../manifests/local_manifest.xml)) or tested release tag rather than unverified HEAD.

### 3.2 Overlay-First Architecture & Minimal Atomic Patch Queue
- **Never patch upstream code where Portage, sysctl, Kconfig, or policy JSON suffices.** All exclusions (`package.mask`, `make.defaults`, `profiles/appliance`), kernel options, `nftables` rules, `usbguard`, `chrony`, and Chromium policies live inside `overlay-amd64-titanium/`, `kernel/`, and `gn/`.
- Keep [patches/chromiumos/SERIES](../patches/chromiumos/SERIES) strictly limited to minimal behavioral diffs (`0001`–`0005`, < 200 lines total):
  1. Maintain clean patch branches in `src/platform2` and `src/third_party/chromium/src`.
  2. When rebasing onto a new `stabilize-*` tag or 4-week milestone:
     ```bash
     git -C src/platform2 rebase --onto "${NEW_TAG}" "${OLD_TAG}" titaniumos-platform2
     git -C src/platform2 format-patch -N --no-numbered "${NEW_TAG}..titaniumos-platform2"
     ```
  3. Immediately run the pre-build gates before invoking `cros_sdk`:
     ```bash
     DRY_RUN=true ./scripts/apply-patches.sh /path/to/chromiumos
     python3 ./scripts/verify-repo.py
     ```
- Audit [gn/chromium-titanium.args](../gn/chromium-titanium.args) and managed policy schemas on every major milestone jump (`R<M>` -> `R<M+1>`) for deprecated, renamed, or newly added dangerous browser features (e.g., new AI/WebNN/USB/telemetry GN flags).

### 3.3 Decouple Urgent Browser 0-Day Uprevs from Milestone Rebases
- Chromium exploits account for the majority of desktop 0-days. When upstream Chrome Releases ships an urgent security refresh:
  1. Advance only the `chromeos-chrome` ebuild / `stabilize-*` patch point on the active `release-R<M>-<P>.B` branch rather than attempting an untested 4-week milestone jump.
  2. Because TitaniumOS strips V8 JIT (`DefaultJavaScriptJitSetting = 2`), PDFium V8/XFA, NaCl, and default extensions, many upstream V8 JIT/PDFium CVEs have reduced or zero exploitability in default posture — but browser patches must still ship rapidly because untrusted renderer JS/WASM/WebRTC/Blink parsers remain reachable.

### 3.4 Staged Offutt Promotion, Anti-Rollback, & Anti-Freeze Heartbeat
Promote images across TitaniumOS's four canonical Offutt channels (`canary` -> `alpha` -> `beta` -> `stable`):

1. **`canary` (Automated Gate)**: Triggered on rebase commits; must pass `verify-repo.py`, `DRY_RUN=true apply-patches.sh`, and verified `build_image --enable_rootfs_verification`.
2. **`alpha` (Hardware + Future-Upgrade Gate)**:
   - Boot-test on reference `amd64-generic` hardware (verifying UEFI Secure Boot `PK`/`KEK`/`db`, `dmsetup status vroot`, `nftables`, `usbguard`, `chrony` NTS, and PQC TLS `X25519MLKEM768`).
   - Run **GrapheneOS's future-upgrade test**: publish candidate `YYYY.MM.DD.RR` to `alpha`, then publish a synthetic test payload `YYYY.MM.DD.(RR+1)` to a private `canary`/`alpha` host and confirm `update_engine` passes Offutt hybrid **Ed25519 + ML-DSA-87 + RSA-4096 + SHA-512** validation and reboots cleanly into the inactive slot.
3. **`beta` (Public Soak)**: Hold for `24–72 hours` on routine updates (compressed to `4–12 hours` for P0 actively exploited 0-days).
4. **`stable` (Ramp & Rollback Floor)**:
   - Publish full + delta updates (`offutt-ctl publish --delta-from <PREV_VER>`) with staged rollouts (`--rollout-pct 25` -> `--rollout-pct 100`).
   - After any P0/P1 vulnerability fix (especially OTA, kernel LPE, or renderer escape CVEs), advance **`--min-version <FIXED_VERSION>`** so compromised mirrors cannot downgrade devices to vulnerable builds.
5. **Catalog Anti-Freeze Heartbeat (`expires_at`)**:
   - Because `offutt-server` fails closed with HTTP `503` whenever `catalog.json` `expires_at` passes (default `--ttl-hours 168`), **re-sign on the air-gapped signing host every `72–96 hours`** even if no new OS build is cut, upload the refreshed `catalog.json`, and run `sudo systemctl reload offutt-server` (`SIGHUP`). Verify `/healthz` returns `200` and verify signatures offline with `offutt-ctl verify-catalog`.

### 3.5 Severity & Response SLA Matrix

| Priority | Trigger Examples | Triage SLA | `alpha` Target | `stable` Target | Post-Fix Action |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **P0 (Critical / Active Exploit)** | CISA KEV or in-the-wild Chromium 0-day; Linux kernel local/remote RCE or sandbox escape; `update_engine` / Offutt / crypto signature flaw | `< 4 hours` | `< 12 hours` | `24–48 hours` | Bump Offutt `--min-version` to patched release; rotate keys immediately if key compromise suspected |
| **P1 (High)** | Scheduled Chrome Stable security update; affected Linux LTS CVE in enabled `amd64-titanium` config; High/Critical Gentoo GLSA (`openssl`, `glibc`, `crosvm`, `nftables`); RustSec advisory on `Offutt` | `< 24 hours` | `24–48 hours` | `3–5 days` | Emit delta payload (`--delta-from`) for rapid fleet uptake; review `--min-version` |
| **P2 (Routine / Milestone)** | Medium/Low CVEs; 4-week ChromiumOS milestone rebase (`R<M>` -> `R<M+1>`); `hardened_malloc` minor updates; non-urgent toolchain bumps | Weekly | Next milestone window | After 48–72h Beta soak | Audit [gn/chromium-titanium.args](../gn/chromium-titanium.args), policies, and `EXCLUSIONS.md` for new upstream subsystems |

---

## 4. Upstream Monitoring for CVEs & Fixes

Automate daily feed polling so advisories surface in a single triage queue and are automatically filtered against what `amd64-titanium` actually compiles and ships.

### 4.1 Canonical Upstream Feeds

| Ecosystem Stream | Primary Machine-Readable Sources | What to Track |
| :--- | :--- | :--- |
| **Chrome & ChromeOS Releases** | • Atom/RSS: `https://chromereleases.googleblog.com/feeds/posts/default`<br>• Chromium Dash Releases: `https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=ChromeOS&num=10`<br>• Milestones & Schedule: `https://chromiumdash.appspot.com/fetch_milestones` and `fetch_schedule` | New `Stable` / `Beta` ChromeOS versions, `ChromeOS` vs `Linux` security patch lists, CVE IDs, and "exploited in the wild" flags |
| **Linux Kernel CVEs** | • Official Linux CNA Git: `https://git.kernel.org/pub/scm/linux/security/vulns.git` (`cve/published/**/*.json`)<br>• Mailing list / Atom: `https://lore.kernel.org/linux-cve-announce/` | CVE JSON entries containing `programFiles`, introducing commit, and exact per-branch fix commits (e.g., `6.6.x` LTS) |
| **Gentoo & Portage Userspace** | • GLSA RSS: `https://security.gentoo.org/glsa/feed.rss`<br>• GLSA Git DB: `https://anongit.gentoo.org/git/data/glsa.git` | Security advisories for Gentoo packages present in `amd64-titanium` (`equery-amd64-titanium list '*'`) |
| **Cross-Ecosystem KEV & OSV** | • CISA KEV JSON: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`<br>• CVE List v5: `https://github.com/CVEProject/cvelistV5`<br>• OSV.dev API: `https://api.osv.dev/v1/querybatch` | Active exploitation deadlines; unified package + Rust + kernel queries |
| **Hardening Upstreams** | • `GrapheneOS/Vanadium` Releases & Commits Atom: `https://github.com/GrapheneOS/Vanadium/releases.atom`<br>• `GrapheneOS/hardened_malloc` Atom: `https://github.com/GrapheneOS/hardened_malloc/releases.atom` | New Chromium telemetry/privacy regressions, V8/PDFium hardening flags, and allocator fixes |
| **Offutt Rust Workspace** | • GitHub Dependabot (`adpaolucci/Offutt`)<br>• `cargo audit` / `cargo deny check advisories` (RustSec) | Advisories against `fips204`, `ed25519-dalek`, `rsa`, `axum`, `tokio`, `quick-xml`, and `Cargo.lock` |

### 4.2 Practical Triage & Kconfig-Aware Filtering

#### A. Poll ChromeOS Stable Channel Releases via Chromium Dash
```bash
curl -fsSL 'https://chromiumdash.appspot.com/fetch_releases?channel=Stable&platform=ChromeOS&num=5' \
  | jq -r '.[] | "\(.version)\tchromeos_branch=\(.milestone)\ttime=\(.time)"'
```

#### B. Filter Linux Kernel CNA CVEs Against TitaniumOS Stripped Subsystems
Because NVD feeds lack file granularity, **always prefer `linux/security/vulns.git`**. TitaniumOS compiles out huge kernel surfaces (`CONFIG_IA32_EMULATION`, `CONFIG_COMPAT`, `CONFIG_IO_URING`, `CONFIG_USERFAULTFD`, `CONFIG_KPROBES`, `CONFIG_FTRACE`, `CONFIG_DEBUG_FS`, `CONFIG_NTFS3_FS`, `CONFIG_CIFS`, `CONFIG_BT`, `CONFIG_USB4`, `CONFIG_USB_VIDEO_CLASS`, `CONFIG_FIREWIRE`, `CONFIG_NFS_FS`, `CONFIG_BTRFS_FS`, `CONFIG_XFS_FS`, legacy crypto ciphers). Intersecting a CVE's `programFiles` against disabled paths/configs eliminates ~80–95% of false-positive kernel CVE noise:

```bash
# Inside a local clone of https://git.kernel.org/pub/scm/linux/security/vulns.git:
git pull --ff-only
python3 - <<'PY'
import glob, json

EXCLUDED_PREFIXES = (
    "fs/io_uring/", "io_uring/", "mm/userfaultfd.c",
    "fs/ntfs3/", "fs/smb/", "fs/nfs/", "fs/btrfs/", "fs/xfs/", "fs/ceph/",
    "net/bluetooth/", "drivers/bluetooth/", "drivers/thunderbolt/",
    "drivers/media/usb/uvc/", "drivers/firewire/", "drivers/infiniband/",
    "net/nfc/", "net/dccp/", "net/sctp/", "net/tipc/", "net/rds/",
    "arch/x86/ia32/",
)

for path in sorted(glob.glob("cve/published/2026/CVE-*.json"))[-50:]:
    data = json.load(open(path))
    cve = data["cveMetadata"]["cveId"]
    affected = data.get("containers", {}).get("cna", {}).get("affected", [])
    files = [f for a in affected for f in a.get("programFiles", [])]
    if files and all(f.startswith(EXCLUDED_PREFIXES) for f in files):
        continue  # Compiled out or blacklisted in amd64-titanium
    print(f"{cve}: {files[:5]}")
PY
```

For accurate full-build filtering, cross-reference `programFiles` against the exact object files (`*.o`) emitted in the `amd64-titanium` kernel build directory (`find "${KBUILD_OUT}" -name '*.o'`).

#### C. Match Gentoo GLSAs & Rust Advisories Against Board Artifacts
```bash
# Export Portage SBOM from cros_sdk build sysroot:
equery-amd64-titanium list '*' > titaniumos-sbom.txt

# Audit Offutt pure-Rust dependencies against RustSec:
(cd /path/to/Offutt && cargo audit && cargo deny check advisories)
```

### 4.3 Reference Automated Monitoring Workflow
Deploy a scheduled daily workflow (`.github/workflows/upstream-monitor.yml` on `adpaolucci/TitaniumOS`) that:
1. Fetches the ChromeOS Stable release feed (`chromiumdash`), Chrome Releases RSS, CISA KEV JSON, `Vanadium` releases feed, and recent Linux Kernel `vulns.git` commits.
2. Runs `cargo audit` on `adpaolucci/Offutt` (or consumes Dependabot GraphQL alerts).
3. Filters out kernel CVEs confined exclusively to disabled `amd64-titanium` paths.
4. Opens or updates a pinned GitHub triage issue (`label: upstream-watch`) whenever a new ChromeOS Stable tag, CISA KEV hit, Vanadium release, or non-excluded kernel/Rust CVE appears.

---

## Summary Checklist for Release Operators

- [ ] New ChromiumOS Stable `stabilize-*` tag or Chrome security release triaged within SLA.
- [ ] `patches/chromiumos/SERIES` cleanly rebased via `git rebase --onto` (no dirty merge commits).
- [ ] `DRY_RUN=true ./scripts/apply-patches.sh` + `python3 ./scripts/verify-repo.py` passed cleanly.
- [ ] Build executed with mandatory `--enable_rootfs_verification --noenable_boot_cache`.
- [ ] Release manifest snapshotted (`repo manifest -r`) and signed alongside `v<VERSION>` tag.
- [ ] Synthetic `N+1` future-upgrade gate passed on `alpha` before promoting to `beta`/`stable`.
- [ ] Offutt signed with offline Ed25519 + ML-DSA-87 + RSA-4096 keys; `--min-version` raised after critical CVE fixes; `catalog.json` heartbeat refreshed every 72–96h.
