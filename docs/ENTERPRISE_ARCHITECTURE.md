# TitaniumOS Local Identity & Sovereign Enterprise Architecture

> **Status: Core Daemon Implemented (`titanium-entd` `-r5`, 14 modules) — Fleet Servers & Enrollment UI Planned**
>
> Current shipped Alpha builds (`2026.12.15.4-alpha.1`) run `profiles/dev-autologin` exclusively for VM and hardware evaluation. In-repo, `crates/titanium-entd` (`titaniumos-entd-0.1.0-r5.ebuild`) implements hybrid PQC envelope parsing/verification, hardening floor validation, multi-layer policy merging, bounded lifecycle actions with `titanium-receipt-v1` parity (`offutt-ctl verify-receipt`), Wave 3 pure-Rust OIDC+PKCE and LDAPS 636 multi-DC clients, `nftables`/ONC/USBGuard compilers, RFC 5424/5425 TLS syslog shipping, and `PATCH-OTA-MIRROR` pinning (`0002-update-engine-offutt-pinning.patch`). Fleet backend servers (`offutt-fleet`/Worker) and interactive enrollment UI remain planned. This document specifies interactive local user account creation on `profiles/base` and **opt-in**, zero-Google-cloud enterprise identity, policy, telemetry, monitoring, and Offutt OTA parity across **Cloudflare Zero Trust**, **Synology DSM 7.2+**, and **Windows Server (2022/2025) + Active Directory (AD DS)**.

---

## 1. Architectural Principles & Decision Records (`ADR-ENT-001` – `ADR-ENT-008`)

### `ADR-ENT-001`: Strict Zero-Telemetry Unmanaged Default
- Fresh `profiles/base` and `profiles/appliance` installs boot in `management_mode = unmanaged`.
- When unmanaged, the enterprise daemon (`titanium-entd`) exits cleanly or stays unstarted: **zero listening sockets, zero periodic timers, zero outbound DNS/HTTP traffic, and zero identity endpoints contacted**.
- Enterprise features activate solely through an explicit owner enrollment action (`Ctrl+Alt+E` at first-boot OOBE, USB enrollment bundle, or administrator-staged stateful seed verified against an offline-pinned organization authority key).

### `ADR-ENT-002`: Pure-Rust Privilege-Separated Daemon (`titanium-entd`)
- All enterprise networking, cryptographic verification, OIDC, `LDAPS`, policy merging, syslog shipping, and bounded action dispatch live in a single pure-Rust daemon, **`titanium-entd`**, replacing ChromeOS's C++ `cloud_policy` + Google DMServer + Samba/Kerberos `authpolicyd` stacks.
- **Process isolation:** Runs as dedicated non-root user/group `titanium-ent:titanium-ent` inside `minijail0` with strict `seccomp-bpf`, read-only rootfs, no `CAP_SYS_ADMIN`, dedicated SELinux domain, and private `/run/titaniumos/` / `/var/lib/titaniumos-ent/` state paths.
- **Zero C LDAP/Kerberos/Samba attack surface:** `chromeos-base/authpolicyd`, `smbprovider`, `smbfs`, `krb5`, and `samba` remain **permanently masked** in `profiles/base/package.mask`.
- **IPC boundary:** Communicates over allowlisted D-Bus interfaces with `session_manager`, `cryptohomed` (`UserDataAuth`), `attestationd`, `chapsd`, `shill`, and `update_engine` — never executing arbitrary shell scripts or spawning `/bin/sh`.

### `ADR-ENT-003`: Hybrid & Pure Post-Quantum Offline Authority (`ECDSA P-384` / `Ed25519` + `ML-DSA-87` / Pure `ML-DSA-87`)
- Mirrors Offutt `schema_version = 3` trust separation and the Dec 30, 2026 USG/NIST transition baseline so a compromised **Cloudflare Worker/R2 bucket**, **Synology NAS**, or **Windows Server / IIS / Domain Admin account** cannot forge enrollment mandates, policies, or remote lifecycle actions.
- Supports three `SigningProfile` modes on every authoritative control-plane object (`SignedEnvelope<T>`):
  - `hybrid_p384_mldsa87` (`ecdsa-p384+mldsa87`): CNSA-aligned interim hybrid requiring `ECDSA P-384 + SHA-384` (`p384_key_id`, `signature_p384_b64` — 96-byte IEEE P1363 `r || s` over 97-byte SEC1 anchors) **and** NIST FIPS 204 `ML-DSA-87` (`pqc_key_id`, `signature_ml_dsa_87_b64`).
  - `pure_mldsa87` (`mldsa87`): Post-2027 strict pure PQC mode requiring FIPS 204 `ML-DSA-87` only and prohibiting classical signatures or `< 384`-bit curves.
  - `hybrid_ed25519_mldsa87` (`ed25519+mldsa87`): Backward-compatible legacy v1/v2 `Ed25519 + ML-DSA-87` mode (used when `signing_profile` is omitted).
- Domain-separation prefixes & `ML-DSA-87` contexts remain fixed:
  - Enrollment manifest: `titanium-enroll-v1`
  - Signed policy bundle: `titanium-policy-v1`
  - Bounded lifecycle action: `titanium-action-v1`
  - Device completion receipt: `titanium-receipt-v1` (`device_signature_p384_b64` or legacy `device_signature_ed25519_b64`)
- Every envelope enforces a monotonic `epoch` / `action_seq` and bounded `expires_at` anti-freeze TTL. Devices reject regressed epochs, expired envelopes, unknown key IDs, or profile/signature downgrades.

### `ADR-ENT-004`: Unified Identity Engine — Synology Directory/LDAP & Windows Server AD DS
TitaniumOS supports **Synology Directory Server** (Samba 4 AD DC), **Synology LDAP Server** (OpenLDAP `slapd`), and **Windows Server 2022/2025 Active Directory Domain Services (AD DS)** without domain-joining via Samba, Kerberos, or SMB `SYSVOL`/`Registry.pol` GPO parsing on the endpoint:

| Directory / IdP Backend | Backing Technology | Directory Schema / Group Attribute | Recommended When | Footprint / Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Windows Server 2022/2025 AD DS** | Microsoft AD DS (+ optional AD FS / AD CS / NPS) | AD `user` / `group`, `memberOf` (transitive via `LDAP_MATCHING_RULE_IN_CHAIN`), `userAccountControl`, `sAMAccountName` / `userPrincipalName` | Existing corporate Windows Server / AD forest, Enterprise CA (`AD CS`), and `NPS` RADIUS infrastructure | No endpoint AD domain join (`Chromad`-style Samba/Kerberos stays masked); zero `SYSVOL` / `Registry.pol` parsing |
| **Synology Directory Server** | Samba 4 AD DC | AD `user` / `group`, `memberOf` (nested groups supported), `sAMAccountName` / `userPrincipalName` | Mixed LAN fleets with Windows Pro/Enterprise PCs or AD-integrated SMB shares on a DS923+-class NAS | Higher (AD DNS + Kerberos KDC + Samba DC) |
| **Synology LDAP Server** | OpenLDAP (`slapd`) | RFC 2307 `posixAccount` / `posixGroup` (`uid`, `gidNumber`, `memberUid`) | Pure TitaniumOS, Linux, and DSM environments with no Windows domain-join requirement | Lower (single lightweight directory service) |

**Architectural Recommendation:**
1. **Primary interactive login — `OIDC + PKCE`:** Use **Cloudflare Access OIDC**, **Synology SSO Server (`Account type: Domain/LDAP`)**, or **Windows Server AD FS (`OIDC + PKCE` Application Group)** (or Entra ID / Cloudflare Access hybrid) in front of the directory. All three share **one unified pure-Rust OIDC verifier** inside `titanium-entd` with full MFA, passkey, and smart-card support.
2. **Direct headless / fallback login — Pure-Rust `LDAPS` (`TCP/636`, TLS 1.3):** Implemented directly in `titanium-entd` using `rustls` + pinned organization Root CA (`AD CS` or Synology CA). Cleartext `TCP/389` and `StartTLS` downgrade are **unconditionally rejected**. A profile config flag (`directory_schema: "ad_memberof" | "rfc2307_posix"`) selects queries across AD DS, Directory Server, and LDAP Server, with **three AD DS parity extensions** in `ad_memberof` mode:
   - **Multi-DC failover:** Ordered `ldaps_urls: [...]` list or pinned `_ldaps._tcp.<domain>` SRV resolution (validated strictly against pinned CA + DC hostname SANs).
   - **Transitive nested AD groups:** `LDAP_MATCHING_RULE_IN_CHAIN` OID (`1.2.840.113556.1.4.1941`) when `ad_nested_groups: true`.
   - **AD account state enforcement:** Evaluates `userAccountControl` (`ACCOUNTDISABLE` `0x0002`, `LOCKOUT` `0x0010`), `accountExpires`, and `pwdLastSet == 0` on login and offline-lease renewal.

### `ADR-ENT-005`: Triple Sovereign Control Planes Sharing One `/v1/*` Contract
Operators select one control-plane backend at enrollment (with optional failover mirrors for policy/OTA reads):

- **Cloudflare Zero Trust Backend (`cloudflare_zt`):**
  - Identity: Cloudflare Access OIDC + PKCE + WARP device posture + optional `chapsd` mTLS client cert.
  - Transport auth: Per-device Access Service Token (`CF-Access-Client-Id` / `CF-Access-Client-Secret`) + mTLS + device signature.
  - Control plane: `titanium-fleet-ingest` Worker backed by D1 (`devices`, `policies`, `actions`, `alerts`), Workers Analytics Engine (`titanium_heartbeats`), R2 (`audit-logs/*.jsonl.gz`), and Cloudflare DEX/Gateway logs (fits inside Free / Zero Trust Free tiers at `` `$0/mo` `` for small fleets and scales seamlessly).
- **Synology DSM 7.2+ Sovereign Backend (Two Progressive Tiers):**
  - **`Tier A` (`synology_tier_a`) — 100% Native DSM Packages (Zero Containers):**
    - **SSO Server** (`OIDC + PKCE`) + **Directory Server** or **LDAP Server** (`LDAPS TCP/636`)
    - **Log Center** (`IETF RFC 5424` Syslog over **TLS 1.3 / RFC 5425 `TCP/6514`**) for native indexing, Btrfs snapshot retention, and DSM alerts
    - **Web Station / Reverse Proxy (HTTPS)** serving static offline-signed policy bundles, signed action manifests, and the local Offutt OTA mirror (+ optional HTTPS WebDAV drop for periodic inventory JSON)
  - **`Tier B` (`synology_tier_b`) — Optional Pure-Rust `offutt-fleet` Container (Synology Container Manager):**
    - Single static Rust binary (`Axum + SQLite`, `< 30 MB` RSS target) exposing the **exact same `/v1/*` REST API** as the Cloudflare Worker, delivering dynamic device dashboards, automated CSR signing workflow hooks, action queues, and local forwarding into DSM Log Center `TCP/6514`.
- **Windows Server (2022/2025) + Active Directory Backend (Two Progressive Tiers):**
  - **`Tier A` (`windows_ad_tier_a`) — Zero Extra Daemons on Windows Server:**
    - **AD FS** (`OIDC + PKCE` Application Group) or direct **AD DS `LDAPS` (`TCP/636`, TLS 1.3)** with multi-DC failover, transitive nested groups, and `userAccountControl` checks
    - **AD CS (Enterprise CA)** for device/server PKI (with CRL/OCSP revocation) + **Windows Server NPS (RADIUS)** for `802.1X` WPA3-Enterprise/wired EAP-TLS
    - **IIS (HTTPS + AD CS TLS/mTLS) + DFSR** serving the identical static offline-signed `/policies/` (mapped to AD OUs `ou:<dn>` & Security Groups `group:<cn>`), `/actions/`, and `/offutt/` branch-replicated OTA mirror (signed offline with native Windows `offutt-ctl`)
    - **Telemetry:** Direct `RFC 5424` Syslog over **TLS 1.3 (`TCP/6514`)** to an existing org SIEM (Wazuh, Splunk, Graylog, Elastic, or Azure Sentinel AMA), since Windows Server has no built-in syslog receiver like DSM Log Center
  - **`Tier B` (`windows_ad_tier_b`) — `offutt-fleet` Native Windows Service:**
    - The exact same static pure-Rust `offutt-fleet` binary running as a native **Windows Service** (`< 30 MB` RSS target) exposing `/v1/*`, bridging `chapsd` CSRs to **AD CS**, querying AD groups over local LDAPS, and writing structured audit events to a dedicated **Windows Event Log** channel (`Applications and Services Logs -> TitaniumOS-Enterprise`) for native WEF / Sentinel / Splunk / Wazuh / SCOM ingestion.

### `ADR-ENT-006`: Bounded Offline-Signed Lifecycle Actions Only
- TitaniumOS strictly prohibits arbitrary remote command execution, remote shell push, remote package installation scripts, or interactive screen capture.
- Only **5** enumerated actions signed by the offline `Ed25519 + ML-DSA-87` org authority key are accepted:
  1. `FORCE_OTA_CHECK`
  2. `LOCK_SESSION`
  3. `REVOKE_AUTH_LEASE`
  4. `REBOOT_SCHEDULED`
  5. `REMOTE_WIPE`

### `ADR-ENT-007`: Immutable Hardening Floor vs. Policy-Configurable Controls
Enterprise policy envelopes **cannot** weaken TitaniumOS's core platform trust root:

| Category | Immutable Floor (NEVER Overridable by Policy) | Policy-Configurable by Signed Enterprise Envelope |
| :--- | :--- | :--- |
| **Boot & Kernel Integrity** | UEFI Secure Boot, `dm-verity` (`error_behavior=eio`), `CONFIG_CFI_CLANG=y` (non-permissive), `CONFIG_MODULE_SIG_FORCE=y` (SHA-512), `lockdown=confidentiality`, pure TPM 2.0 (`-tpm tpm2 -tpm_dynamic`) | None (always locked) |
| **Identity & Recovery Escrow** | `AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY` blocked (`0001-oobe-local-offline-accounts.patch`); Gaia OAuth stripped; no C `authpolicyd`/`krb5`/`smbfs` | Local vs OIDC/LDAPS login modes, `offline_lease_ttl_hours`, ephemeral/guest/kiosk modes, password/PIN length floor |
| **OTA Cryptography** | Offutt hybrid `Ed25519 + ML-DSA-87 + RSA-4096 + SHA-256 + SHA-512` verification, anti-rollback, anti-freeze freshness check | `offutt.mirror_url`, channel (`stable`/`beta`/`alpha`), `target_version_prefix`, maintenance window, scatter, P0 `min_allowed_version` raise |
| **Browser & Network** | `SitePerProcess: true`, `HttpsOnlyMode: "force_enabled"`, `SSLVersionMin: "tls1.2"`, `PostQuantumKeyAgreementEnabled: true`, `EncryptedClientHello`, `ExtensionInstallBlocklist` default-deny semantics | Enterprise allowlisted extension IDs, org Root CA trust, DoH template (Quad9 / Gateway / Synology), `802.1X` ONC, WARP/WireGuard profile, enterprise LAN allowlist endpoints |
| **Telemetry & Peripherals** | Zero Google telemetry/RLZ/Finch/UMA/crash upload; guest `crosvm` RFC1918 isolation preserved | Privacy-bounded telemetry tier (`none` -> `full_fleet`), USBGuard org VID/PID allowlist rules, printing/camera/audio-capture opt-in for managed workstations |

### `ADR-ENT-008`: On-Device Transparency Inspector
- Planned read-only local page (`chrome://titanium-management` / bundled offline viewer) displays:
  - Active `management_mode` (`unmanaged`, `cloudflare_zt`, `synology_tier_a`, `synology_tier_b`, `windows_ad_tier_a`, `windows_ad_tier_b`)
  - Organization ID, pinned `key_id` + `pqc_key_id`, active `policy_epoch`, and expiry timestamp
  - Active telemetry tier, destination hostname, last transmission timestamp, and byte/event counters
  - Exact hardening controls locked by the immutable floor vs overridden by enterprise policy

---

## 2. Interactive Local User Account Creation & Multi-User Lifecycle (`profiles/base`)

### 2.1 First-Boot OOBE & Login Flow
Production `profiles/base` and `profiles/appliance` replace the dead Google Gaia sign-in webview (suppressed by `--disable-gaia-services` in `0001-oobe-local-offline-accounts.patch`) with a native local OOBE provisioning screen (workstream **`PATCH-IDENT-ASH`**). `profiles/dev-autologin` (`0008-titaniumos-autologin-session.patch`) remains strictly isolated to automated KVM/Hyper-V CI testing and is never shipped as production.

```mermaid
flowchart TD
    Boot["Cold Boot (dm-verity + TPM 2.0 PCR 11)"] --> CheckEnroll{"install_attributes.pb\nenrolled?"}
    CheckEnroll -->|"Yes"| EntLogin["Managed Login Screen\n(OIDC / LDAPS / Guest / Kiosk)"]
    CheckEnroll -->|"No"| CheckUsers{"Existing local\nowner vault?"}
    CheckUsers -->|"Yes"| LocalLogin["Local User Picker\n(Password / TPM PIN / Add Person)"]
    CheckUsers -->|"No"| OOBE["First-Boot OOBE\n(No Network Required)"]
    OOBE --> CreateLocal["Create Local Owner Account\n(Display Name + Username + Passphrase)"]
    OOBE --> EnrollTrig["Enterprise Enrollment\n(Ctrl+Alt+E: USB / URL / QR)"]
    OOBE --> EphemeralGuest["Temporary Guest Session\n(Ephemeral Vault)"]
    CreateLocal --> SealVault["cryptohomed:\nCreatePersistentUser -> PreparePersistentVault\n-> AddAuthFactor (Password + optional PIN)"]
    SealVault --> OwnerKey["Generate Device Owner Key\n(/var/lib/devicesettings/owner.key)"]
    OwnerKey --> Desktop["Ash Desktop Session\n(Zero Outbound Traffic)"]
    EnrollTrig --> EnrollFlow["Section 3: TPM 2.0 Attestation\n& chapsd PKCS#11 Enrollment"]
```

### 2.2 Account Provisioning & TPM 2.0 Binding Contract
1. **Local username normalization:** User enters short username (e.g. `alex`) -> normalized to lowercase canonical account ID `<username>@titaniumos.local` (strict allowlist `[a-z0-9._-]{1,32}`, preventing path traversal or D-Bus injection).
2. **Passphrase & TPM PIN rules:**
   - Primary password factor (`AUTH_FACTOR_TYPE_PASSWORD`) enforces a configurable minimum length (default `>= 12` characters on unmanaged `profiles/base`, or higher via signed enterprise policy) sealed to TPM 2.0 PCR 11 via the existing UEFI fixes (`0011-vboot-tpm2-uefi-nvread-authread.patch` and `0012-libhwsec-tpm2-uefi-current-user-pcr11.patch`).
   - Optional quick-unlock **PIN** (`AUTH_FACTOR_TYPE_PIN`) uses TPM 2.0 low-entropy credentials (`le_credentials`) with hardware brute-force lockout counters (`5` failed attempts -> exponential delay / password fallback).
   - `AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY` remains unconditionally rejected (`CRYPTOHOME_ERROR_INVALID_ARGUMENT`).
3. **Provisioning call sequence (`org.chromium.UserDataAuth`):**
   - `StartAuthSession` -> `CreatePersistentUser` -> `PreparePersistentVault` -> `AddAuthFactor` (Password, optional PIN) -> `InvalidateAuthSession` on cancel/error.
4. **Device Owner key lifecycle:**
   - The first created local user triggers `session_manager` `OwnerKeyUtil` to mint the RSA/TPM-protected Device Owner key (`/var/lib/devicesettings/owner.key`) and signed `policy` blob controlling `DeviceAllowNewUsers`, `DeviceGuestModeEnabled`, and removal of secondary local vaults.
5. **Subsequent multi-user management:**
   - Login screen provides **"Add Person"** (when permitted by owner/enterprise policy), creating isolated `cryptohome` vaults per local account.
   - Settings UI supports local password/PIN rotation (`UpdateAuthFactor` requiring an authenticated `AuthSession`) without cloud re-verification.

---

## 3. TPM 2.0 Hardware Attestation Enrollment & `chapsd` PKCS#11 mTLS

### 3.1 Enrollment Ceremony Options
1. **Air-gapped USB bundle:** Operator places signed `titanium-enroll-v1` JSON + pinned org CA PEM onto removable USB (explicitly approved for enrollment inside OOBE before desktop USBGuard restrictions lock untrusted mass storage).
2. **URL + QR / Manual Org Pin:** Operator enters the management endpoint URL (e.g., `https://fleet.corp.example` or `https://fleet.nas.corp.internal`) and confirms the **short `key_id` + `pqc_key_id` fingerprint** visually before trust-on-first-use finishes.
3. **Pre-staged stateful seed:** Factory/staging script writes signed enrollment bundle into `/var/lib/titaniumos-ent/bootstrap/` on the `STATE` partition (never inside `dm-verity` `ROOT-A`, keeping OS images identical and reproducible across organizations).

### 3.2 `titanium-enroll-v1` Schema (`hybrid_p384_mldsa87` Example)
```json
{
  "schema": "titanium-enroll-v1",
  "org_id": "corp.example",
  "org_display_name": "Example Organization",
  "backend_mode": "synology_tier_a",
  "issued_at": "2026-12-20T08:00:00Z",
  "expires_at": "2027-01-20T08:00:00Z",
  "epoch": 1,
  "endpoints": {
    "policy_url": "https://fleet.nas.corp.internal/titaniumos/policies/",
    "actions_url": "https://fleet.nas.corp.internal/titaniumos/actions/",
    "offutt_mirror_url": "https://offutt.nas.corp.internal/",
    "oidc_issuer": "https://sso.nas.corp.internal/webman/sso",
    "oidc_client_id": "titaniumos-workstation",
    "ldaps_urls": [
      "ldaps://dir.nas.corp.internal:636"
    ],
    "ldaps_schema": "ad_memberof",
    "ldaps_base_dn": "DC=corp,DC=internal",
    "ad_nested_groups": true,
    "syslog_tls_host": "log.nas.corp.internal:6514",
    "telemetry_api_url": null
  },
  "trust_anchors": {
    "org_p384_pubkey_b64": "<BASE64_RAW_97B_SEC1_P384_PK>",
    "org_mldsa87_pubkey_b64": "<BASE64_RAW_MLDSA87_PK>",
    "org_tls_ca_pem_sha256": "<HEX_SHA256_ROOT_CA>",
    "offutt_p384_pubkey_b64": "<BASE64_RAW_97B_OFFUTT_P384_PK>",
    "offutt_mldsa87_pubkey_b64": "<BASE64_OFFUTT_MLDSA87_PK>"
  },
  "device_pin": {
    "allow_re_enroll_same_org": true,
    "require_tpm_ek_attestation": true,
    "require_chaps_mtls": true
  },
  "signing_profile": "hybrid_p384_mldsa87",
  "p384_key_id": "<8_BYTE_HEX>",
  "pqc_key_id": "<8_BYTE_HEX>",
  "signature_p384_b64": "<BASE64_96B_IEEE_P1363>",
  "signature_ml_dsa_87_b64": "<BASE64>"
}
```

### 3.3 Hardware Attestation & `chapsd` PKCS#11 Client Certificate Provisioning
1. `titanium-entd` reads TPM 2.0 **Endorsement Key (EK)** certificate/hash and generates an **Attestation Identity Key (AIK)** quote via `attestationd` / `trunksd` binding `{device_id, tpm_ek_sha256, pcr_digest, enrollment_nonce}`.
2. `titanium-entd` instructs **`chapsd`** (PKCS#11 system token, `CKA_EXTRACTABLE=false`, `CKA_SENSITIVE=true`) to generate an **ECDSA P-384** keypair inside the TPM 2.0 and outputs a PKCS#10 CSR.
3. On **`Tier B` / Cloudflare (`/v1/enroll`)**, the backend verifies the TPM quote, org enrollment token, and CSR, then issues a short-lived device client certificate signed by the **Cloudflare Client CA** (for mTLS Access), **Synology PKI CA**, or **Windows Server AD CS (Enterprise CA)** (with native CRL/OCSP revocation; EST/RFC 7030 optional on `windows_ad_tier_a`). On **`Tier A`**, operators may alternatively import a pre-signed PKCS#12/CSR response during staging.
4. Once `chapsd` stores the certificate and `titanium-policy-v1` initial validation passes, `titanium-entd` locks `enterprise.management_mode`, `enterprise.org_id`, `enterprise.key_id`, `enterprise.pqc_key_id`, and `enterprise.device_id` into **`/home/.shadow/install_attributes.pb`** (immutable until authorized `REMOTE_WIPE` or physical recovery/powerwash).

---

## 4. Enterprise Authentication & Session Modes

### 4.1 Interactive Login Sequence (OIDC + PKCE & Direct LDAPS)

```mermaid
sequenceDiagram
    participant U as User (Ash Login UI)
    participant E as titanium-entd (Rust)
    participant IdP as Cloudflare Access / Synology SSO / AD FS (OIDC)
    participant Dir as Synology Dir/LDAP or Windows AD DS (LDAPS 636)
    participant CH as cryptohomed (TPM 2.0 PCR 11)

    alt Primary Flow: OIDC + PKCE (Cloudflare Access, Synology SSO, or AD FS)
        U->>E: StartEnterpriseSignIn(username_hint)
        E->>IdP: Authorization Request + S256 PKCE + nonce (TLS 1.3)
        IdP-->>U: Webview Login (Passkey / MFA / Directory Creds)
        IdP-->>E: Authorization Code
        E->>IdP: Token Exchange (code + code_verifier + optional chapsd mTLS)
        IdP-->>E: ID Token + Access JWT (RS256/ES256 verified against pinned JWKS)
        E->>E: Verify iss, aud, exp, nonce, email/sub, groups[]
    else Direct Bind Flow: Pure-Rust LDAPS (TCP/636, TLS 1.3)
        U->>E: StartLdapsSignIn(user, password)
        E->>Dir: LDAPS Bind (rustls, multi-DC failover, pinned CA, no StartTLS fallback)
        Dir-->>E: Bind OK + UAC/expiry checks + Entry (memberOf / IN_CHAIN / posixGroup)
        E->>E: Zeroize password buffers immediately after vault derive/auth
    end

    E->>CH: Open Vault by Session Mode (persistent / ephemeral / managed_guest / kiosk_pwa)
    CH-->>E: Mounted Vault + AuthSession OK
    E->>E: Start offline_lease_ttl_hours timer & apply signed group policy overlay
    E-->>U: Launch Hardened Ash Session
```

### 4.2 Verifier Hardening Rules
- **Outbound TLS 1.3 PQC (`titanium-entd`):** Uses pure-Rust `rustls` + `fips203` (`X25519MLKEM768` preferred, `SECP384R1` sole classical fallback; `X25519` and `SECP256R1` disabled).
- **Cloudflare Access OIDC / Access JWT:**
  - Verify `CF_Authorization` / OIDC ID token signature against pinned team JWKS (`https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`, accepting `ES384` and FIPS 204 `ML-DSA-87` by default; legacy `EdDSA` rejected unless explicitly opted in; `ES256`/`RS256`/`HS256`/`none` always rejected), strict `iss`, `aud`, `exp`, `nbf`, `iat` (skew `<= 60s`), and `nonce`.
  - When WARP is enrolled, verify device posture integration UID and require `chapsd` mTLS on control-plane endpoints.
- **Synology SSO Server OIDC (`DSM 7.2+`) & Windows Server AD FS OIDC:**
  - Requires valid FQDN TLS certificate matching the pinned org Root CA (never QuickConnect or bare IP).
  - Synology SSO Server supports `Domain/LDAP` account mode pulling users from **Synology Directory Server** or **Synology LDAP Server**; **AD FS** uses an OIDC `Application Group` returning `upn` + AD `groups` claims. Both normalize identities (`DOMAIN\user`, `user@domain`, or `user`) into canonical TitaniumOS account IDs.
- **Direct Pure-Rust `LDAPS` (`TCP/636`):**
  - Escapes RFC 4515 LDAP filter characters strictly before querying (`\`, `*`, `(`, `)`, `\0`).
  - Supports ordered **multi-DC failover** (`ldaps_urls`) or pinned `_ldaps._tcp.<domain>` SRV lookup, **transitive nested AD groups** (`1.2.840.113556.1.4.1941` when `ad_nested_groups: true`), and AD account-state enforcement (`userAccountControl` `ACCOUNTDISABLE` `0x0002` / `LOCKOUT` `0x0010`, `accountExpires`, and `pwdLastSet == 0`).
  - Pins org CA fingerprint and requires **TLS 1.3** (`TLS 1.2` only if explicitly enabled by legacy policy; never plaintext `389` or `StartTLS`).
  - Immediately zeroes credential memory (`zeroize` crate) after `cryptohomed` vault derivation and LDAPS bind.

### 4.3 Enterprise Session & Vault Modes

| Mode | Cryptohome Primitive | Offline Behavior | Lifecycle & Use Case |
| :--- | :--- | :--- | :--- |
| **`persistent`** | `CreatePersistentUser` + `PreparePersistentVault` (TPM 2.0 PCR 11) | Cached verifier unlocks offline up to `offline_lease_ttl_hours` (default `168h`; `0` = online-only); immediately invalidated by `REVOKE_AUTH_LEASE` | Assigned staff laptops & dedicated workstations |
| **`ephemeral`** | `PrepareEphemeralVault` (tmpfs / encrypted RAM overlay) | Online login required (optional short lease if configured) | Shared lab desks, shift stations, hot-desking |
| **`managed_guest`** | Zero-credential ephemeral guest session with pre-applied org policies | Available offline with cached signed policy | Public kiosks, conference rooms, clinic intake terminals |
| **`kiosk_pwa`** | Dedicated ephemeral vault + single locked Ash PWA window (`kiosk_app_url`) | Cached signed PWA manifest + watchdog restart on hang/crash | Digital signage, point-of-sale, dedicated web appliance (`profiles/appliance`) |

---

## 5. Signed Policy Engine, Org CA, `802.1X`, WARP/WireGuard, DoH & Hardware Controls

### 5.1 Policy Layering & Hardening Floor Validator
1. **Immutable base layer (`dm-verity`):** `/etc/chromium/policies/managed/titaniumos-hardening.json` and `titaniumos-branding.json` remain read-only on `ROOT-A` (zero overlapping keys).
2. **Signed enterprise layer (`/run/titaniumos/policies/managed/90-enterprise.json`):** Written atomically (`0644`, `root:chronos`) by `titanium-entd` **only after**:
   - Verifying the active `SigningProfile` signatures (`hybrid_p384_mldsa87`, `pure_mldsa87`, or legacy `hybrid_ed25519_mldsa87`) under context `titanium-policy-v1`.
   - Confirming `policy_epoch >= last_seen_epoch` and `now < expires_at`.
   - Running the **Hardening Floor Validator** (`ADR-ENT-007`), which rejects or strips any forbidden key attempting to weaken `SitePerProcess`, `HttpsOnlyMode`, `SSLVersionMin`, `PostQuantumKeyAgreementEnabled`, telemetry disables, or `AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY`.
3. **Overlay precedence (lowest -> highest):**
   1. Organization Default Policy
   2. Device Group / AD OU Policy (`ou:<dn>`)
   3. User / Directory Group (`memberOf` / transitive `IN_CHAIN` / `posixGroup` / OIDC `groups`) Overlay
   4. Device-Specific Override
   5. **Immutable TitaniumOS Hardening Floor** (always wins on conflict)

### 5.2 `titanium-policy-v1` Envelope Example
```json
{
  "schema": "titanium-policy-v1",
  "org_id": "corp.example",
  "scope": "device_group:workstations",
  "policy_epoch": 42,
  "issued_at": "2026-12-20T08:00:00Z",
  "expires_at": "2026-12-27T08:00:00Z",
  "auth": {
    "session_modes_allowed": ["persistent", "ephemeral", "managed_guest"],
    "offline_lease_ttl_hours": 168,
    "min_password_length": 14,
    "allow_pin_unlock": true,
    "pin_min_length": 6,
    "idle_lock_seconds": 300,
    "kiosk_pwa": null
  },
  "network_onc": {
    "org_ca_pem_b64": "<BASE64_PEM_CA_FOR_GATEWAY_OR_SYNOLOGY>",
    "doh_mode": "secure",
    "doh_templates": "https://dns.quad9.net/dns-query",
    "wifi_8021x": {
      "ssid": "Corp-Enterprise",
      "eap": "EAP-TLS",
      "use_chaps_system_cert": true,
      "server_ca_sha256": "<HEX_SHA256_SYNOLOGY_RADIUS_CA>"
    },
    "tunnel": {
      "mode": "none",
      "warp_org": null,
      "wireguard_endpoint": null
    },
    "allowed_enterprise_cidrs": ["10.20.0.10/32"]
  },
  "browser_policy": {
    "ExtensionInstallAllowlist": [],
    "PrintingEnabled": false,
    "VideoCaptureAllowed": false,
    "AudioCaptureAllowed": false,
    "BookmarkBarEnabled": true
  },
  "usbguard_allowlist_rules": [
    "allow id 1050:* serial \"*\" name \"YubiKey\" with-interface 03:00:*"
  ],
  "offutt": {
    "mirror_url": "https://offutt.nas.corp.internal/",
    "channel": "stable",
    "target_version_prefix": "2027.01.",
    "min_allowed_version": "2026.12.15.4",
    "scatter_max_days": 3,
    "maintenance_window_utc": "02:00-06:00"
  },
  "telemetry": {
    "tier": "security_audit",
    "heartbeat_interval_seconds": 900,
    "syslog_tls_enabled": true
  },
  "signing_profile": "hybrid_p384_mldsa87",
  "p384_key_id": "<8_BYTE_HEX>",
  "pqc_key_id": "<8_BYTE_HEX>",
  "signature_p384_b64": "<BASE64_96B_IEEE_P1363>",
  "signature_ml_dsa_87_b64": "<BASE64>"
}
```

### 5.3 Network, PKI, Firewall & Peripheral Integration
- **Org Root CA trust:** Installs pinned enterprise Root CA(s) (e.g., **Cloudflare Managed Gateway G1 CA**, **Synology Root CA**, or **Windows Server AD CS Enterprise Root CA**) into system trust only when declared by signed `titanium-policy-v1`, keeping unmanaged devices free of third-party interception roots.
- **`802.1X` RADIUS (`shill` ONC):** Configures `EAP-TLS` (backed by non-exportable `chapsd` system-token ECDSA P-384 cert) or `PEAP-MSCHAPv2` against **Synology RADIUS Server** or **Windows Server NPS (RADIUS)** with strict TLS server CA pinning (`server_ca_sha256`).
- **Managed tunnels (`WARP` / `WireGuard` / `IKEv2`):** Optional `wireguard` kernel interface (`CONFIG_WIREGUARD`), Windows Server **RRAS IKEv2**, or headless Cloudflare WARP enrollment (`mdm.xml` service token stored `0600` in `/var/lib/titaniumos-ent/`) managed declaratively from policy.
- **`nftables` host vs. guest isolation:** Populates a dynamic `nftables` set **`@enterprise_allowed_endpoints`** strictly for host `titanium-entd` / `update_engine` traffic to enrolled RFC1918 Synology NAS or Windows Server DC/IIS/NPS/SIEM hosts (`TCP/443`, `TCP/636`, `TCP/6514`). **Guest `crosvm`/`vmtap` interfaces remain unconditionally blocked from all RFC1918, CGNAT, loopback, and link-local ranges.**
- **USBGuard policy drop-ins:** Validated organization rules are written to `/etc/usbguard/rules.d/90-enterprise.conf` (strict parser allowing only `allow id <VID>:<PID> ...` hardware directives; never replacing base boot HID rules or permitting wildcard `allow`).

---

## 6. Enterprise Offutt OTA Controls & Local Mirror (Synology / Windows IIS + DFSR)

Planned workstream **`PATCH-OTA-MIRROR`** extends `update_engine` (`0002-update-engine-offutt-pinning.patch`) so enterprise devices can pull OTA payloads over local gigabit/10GbE LAN from a **Synology Web Station HTTPS mirror** or **Windows Server IIS + DFSR branch-replicated HTTPS mirror** without weakening cryptographic verification:

1. **Signed mirror allowlist:** `update_engine` continues rejecting arbitrary HTTP or unsigned URLs. It accepts a non-`https://offutt.ca/` base URL **only** when `titanium-entd` supplies an active, PQC-verified (`hybrid_p384_mldsa87`, `pure_mldsa87`, or legacy `hybrid_ed25519_mldsa87`) `titanium-policy-v1` specifying `offutt.mirror_url` using `https://` and verified against the pinned org TLS CA.
2. **Zero mirror trust:** The Synology mirror, Windows IIS + DFSR mirror, or Cloudflare R2 CDN cache is completely untrusted for integrity and freshness. `update_engine` **still enforces**:
   - Offline **`SigningProfile`** (`ECDSA P-384 + ML-DSA-87`, strict `ML-DSA-87`, or legacy `Ed25519 + ML-DSA-87`) `SignedCatalogEnvelope` verification (`offutt-catalog-v2`).
   - Offline freshness statement (`offutt-freshness-v1`) anti-freeze `expires_at` and monotonic `OffuttEpoch`.
   - Payload v2 binding (`app_id`, `board`, `channel`, `version`, `source_version`), `RSA-4096` `MetadataSignatureRsa`, streaming **SHA-256**, and streaming **SHA-512** (`OffuttSha512`).
3. **Enterprise fleet rollout controls:**
   - **Channel pinning** (`stable`, `beta`, `alpha`).
   - **`target_version_prefix`** (e.g., hold fleet on `2027.01.*` during qualification).
   - **Scatter & maintenance windows** (`scatter_max_days`, `maintenance_window_utc`) preventing simultaneous office bandwidth saturation or mid-shift reboots.
   - **Emergency P0 floor:** Signed policy `offutt.min_allowed_version` can *raise* (never lower) the device's rollback rejection floor ahead of global mirror propagation.

---

## 7. Telemetry, Audit Logging & Monitoring (Cloudflare vs. Synology vs. Windows Server)

### 7.1 Privacy-Bounded Telemetry Tiers

| Tier | Emitted Signals | Prohibited Data (All Tiers) |
| :--- | :--- | :--- |
| **`none`** *(default unmanaged)* | Zero packets emitted | All browsing history, URLs, search queries, cookies, tabs, screenshots, keystrokes, clipboard, file contents, user documents, precise GPS/location, crash dumps with user memory |
| **`health_only`** | Device ID, OS version, channel, `policy_epoch`, boot slot (`A`/`B`), `dm-verity` status, battery/thermal summary, disk free %, last OTA timestamp | Same strict prohibition list + no user login identifiers |
| **`security_audit`** | `health_only` + login/logout/auth-fail event codes (hashed/pseudonymous subject optional per org), TPM attestation state, SELinux AVC count, USBGuard reject count, `nftables` drop totals, Offutt verification errors, `action_id` receipts | Same strict prohibition list |
| **`full_fleet`** | `security_audit` + CPU/RAM aggregates, Wi-Fi RSSI / SSID class, peripheral VID/PID inventory (approved/blocked), installed policy compliance diff, certificate expiry countdown | Same strict prohibition list |

### 7.2 Cloudflare Zero Trust Pipeline
```mermaid
flowchart LR
    D["TitaniumOS Fleet\n(titanium-entd + chapsd mTLS)"] -->|"HTTPS TLS 1.3 + Access Service Token\n+ mTLS + device sig"| W["titanium-fleet-ingest\n(Cloudflare Worker)"]
    W --> D1["D1 Database\n(devices, policies, actions, alerts)"]
    W --> AE["Analytics Engine\n(titanium_heartbeats)"]
    W --> R2["R2 Bucket\n(audit-logs/*.jsonl.gz)"]
    D -.->|"Optional WARP / Gateway"| DEX["Cloudflare DEX &\nGateway Activity Logs"]
```
- Uses per-device Access Service Tokens (`CF-Access-Client-Id` / `CF-Access-Client-Secret`) scoped strictly to a reusable `Service Auth` Access policy plus `chapsd` mTLS client certificate validation.
- Respects TitanHold's Cloudflare Free-tier guardrails (all 9 public static Pages sites stay 100% static with zero Workers; `titanium-fleet-ingest` runs as a dedicated Access-gated Worker).

### 7.3 Synology DSM 7.2+ Sovereign Pipeline (`Tier A` Native DSM vs. `Tier B` Container)

```mermaid
flowchart LR
    D["TitaniumOS Fleet\n(titanium-entd)"] -->|"RFC 5424 Syslog over TLS 1.3\n(RFC 5425 TCP/6514)"| LC["Synology Log Center\n(DSM 7.2+ Native)"]
    D -->|"HTTPS GET (Pinned CA)"| WS["Synology Web Station\n(/policies, /actions, /offutt)"]
    D -.->|"Optional Tier A Inventory Drop"| WD["WebDAV HTTPS\n(inventory JSON)"]
    D -.->|"Optional Tier B REST /v1/*"| OF["offutt-fleet Container\n(Axum + SQLite, <30 MB RSS)"]
    OF -.->|"Local TLS 6514 Forward"| LC
```

- **`Tier A` — Real-Time Syslog over TLS (`RFC 5424` / `RFC 5425` `TCP/6514`):**
  - Connects directly to **Synology Log Center** (`Log Receiving` -> `IETF (RFC 5424)`, `TCP`, port `6514`, `Enable secure connection (SSL)` with exported DSM CA cert pinned on device).
  - Emits structured data using enterprise SD-ID `[titanium@59999 ...]`:
    ```text
    <134>1 2026-12-20T12:00:00Z wks-001 titanium-entd 1042 SECURITY_EVENT [titanium@59999 org="corp.example" dev="d-7f3a" ver="2026.12.15.4" epoch="42" verity="ok" usbguard_deny="2" avc_deny="0"] usbguard_rejected_mass_storage
    ```
  - Native DSM Log Center provides search, filtering, Btrfs snapshot archiving, retention rotation, and email/webhook alerting with **zero Docker containers** required.
- **`Tier B` — Optional `offutt-fleet` Container (Synology Container Manager):**
  - Shares the exact `/v1/*` REST contract as the Cloudflare Worker (specified in `Offutt/docs/ENTERPRISE_FLEET_AND_MIRROR.md`), giving administrators parity UI/API state (fleet compliance table, certificate rotation alerts, signed action dispatch queue) while keeping 100% of telemetry and keys on-premises.

### 7.4 Windows Server (2022/2025) + AD DS Pipeline (`windows_ad_tier_a` / `windows_ad_tier_b`)
- **`Tier A` (`windows_ad_tier_a`) — Static IIS + DFSR & Direct SIEM Syslog:**
  - **IIS (HTTPS + AD CS TLS/mTLS)** serves `/policies/`, `/actions/`, and `/offutt/` (replicated across branch sites via **DFSR**), signed offline using native Windows **`offutt-ctl`**.
  - Since Windows Server lacks a built-in syslog receiver like Synology Log Center, `titanium-entd` ships the exact same **`RFC 5424` Syslog over TLS 1.3 (`TCP/6514`)** stream directly to an existing org SIEM (**Wazuh**, **Splunk**, **Graylog**, **Elastic**, or **Azure Sentinel AMA**).
- **`Tier B` (`windows_ad_tier_b`) — `offutt-fleet` Native Windows Service:**
  - Runs the identical static pure-Rust `offutt-fleet` binary as a native **Windows Service** (`< 30 MB` RSS target) exposing `/v1/*`, bridging CSRs to **AD CS**, resolving AD groups locally, and writing structured audit records to a dedicated **Windows Event Log** channel (`Applications and Services Logs -> TitaniumOS-Enterprise`) for native **WEF / Sentinel / Splunk / Wazuh / SCOM** ingestion (with optional outbound TLS `6514` forwarding).

---

## 8. Bounded Offline-Signed Lifecycle Actions (`titanium-action-v1`)

### 8.1 Wire Envelope Schema
```json
{
  "schema": "titanium-action-v1",
  "org_id": "corp.example",
  "action_id": "act-20261220-00019",
  "target_device_id": "d-7f3a91c0",
  "tpm_ek_sha256": "<HEX_SHA256_DEVICE_EK>",
  "action_seq": 19,
  "action": "REVOKE_AUTH_LEASE",
  "params": {
    "reason": "offboarding_ticket_418",
    "grace_seconds": 0
  },
  "issued_at": "2026-12-20T12:05:00Z",
  "expires_at": "2026-12-20T13:05:00Z",
  "signing_profile": "hybrid_p384_mldsa87",
  "p384_key_id": "<8_BYTE_HEX>",
  "pqc_key_id": "<8_BYTE_HEX>",
  "signature_p384_b64": "<BASE64_96B_IEEE_P1363>",
  "signature_ml_dsa_87_b64": "<BASE64>"
}
```

### 8.2 Verification & Execution Semantics
- **Replay & misrouting protection:** `titanium-entd` requires exact match on `org_id`, `target_device_id`, and local `tpm_ek_sha256`, strictly monotonic `action_seq > last_executed_seq`, `now < expires_at`, and valid profile-enforced `ML-DSA-87` (+ `ECDSA P-384` or legacy `Ed25519`) signatures (`titanium-action-v1`).
- **Allowed action handlers:**
  1. `FORCE_OTA_CHECK`: Triggers D-Bus `update_engine` check honoring active policy mirror/channel.
  2. `LOCK_SESSION`: Invokes `session_manager` screen lock immediately.
  3. `REVOKE_AUTH_LEASE`: Deletes cached offline enterprise verifier (forcing fresh OIDC/LDAPS login next unlock; preserves local encrypted data until wiped).
  4. `REBOOT_SCHEDULED`: Displays desktop countdown notice (`grace_seconds`, bounded `0..86400`), then calls `powerd` clean reboot.
  5. `REMOTE_WIPE`: Clears `cryptohome` keys and initiates verified powerwash via `session_manager` `InitiateDeviceWipe` (only valid with `tpm_ek_sha256` match and dual offline PQC signature; emits best-effort receipt prior to reboot).
- **Receipts:** Emits signed completion receipt (`action_id`, `action_seq`, `status`, `completed_at`, `device_key_id`, `device_signature_p384_b64` / legacy `device_signature_ed25519_b64`) via `/v1/actions/{action_id}/ack` (`Tier B`/Cloudflare) and structured RFC 5424 syslog event (`Tier A`).

---

## 9. ChromeOS Enterprise Parity Matrix (18 Capabilities)

| # | Capability | Google ChromeOS Enterprise | TitaniumOS + Cloudflare Zero Trust | TitaniumOS + Synology DSM (`Tier A` / `Tier B`) | TitaniumOS + Windows Server AD (`Tier A` / `Tier B`) | TitaniumOS Unmanaged (`profiles/base`) |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Local offline owner/user accounts | Limited / Gaia-first | Optional local or enrolled | Optional local or enrolled | Optional local or enrolled | **Yes (TPM 2.0 PCR 11, no cloud)** |
| 2 | Hardware-backed PIN unlock | Yes (TPM) | Yes (TPM 2.0 `le_credentials`) | Yes (TPM 2.0 `le_credentials`) | Yes (TPM 2.0 `le_credentials`) | Yes (TPM 2.0 `le_credentials`) |
| 3 | Enterprise SSO (`OIDC + PKCE`) | Google Workspace / SAML | **Yes (Cloudflare Access OIDC)** | **Yes (Synology SSO Server OIDC)** | **Yes (AD FS OIDC / Entra hybrid)** | Off |
| 4 | Directory / LDAP auth & group mapping | AD deprecated (cloud sync) | Access/IdP groups via OIDC | **Yes (pure-Rust `LDAPS 636`: AD `memberOf` & RFC 2307 `posixGroup`)** | **Yes (pure-Rust `LDAPS 636`: multi-DC failover, `IN_CHAIN`, UAC)** | Off |
| 5 | Zero C Samba/Kerberos/AD attack surface | Historically `authpolicyd` | **Yes (`authpolicyd` masked)** | **Yes (`authpolicyd` masked)** | **Yes (`authpolicyd` & `SYSVOL` masked)** | **Yes (`authpolicyd` masked)** |
| 6 | TPM 2.0 attestation & enrollment lock | Yes (`install_attributes`) | Yes (`attestationd` + `install_attributes.pb`) | Yes (`attestationd` + `install_attributes.pb`) | Yes (`attestationd` + `install_attributes.pb`) | N/A |
| 7 | Hardware-backed mTLS client certs | Yes (Verified Access / NSS) | **Yes (`chapsd` PKCS#11 ECDSA P-384)** | **Yes (`chapsd` PKCS#11 ECDSA P-384)** | **Yes (`chapsd` + AD CS Enterprise CA)** | Optional manual |
| 8 | Signed policy bundles & PQC authority | Google RSA cloud policy | **Yes (Offline `Ed25519 + ML-DSA-87`)** | **Yes (Offline `Ed25519 + ML-DSA-87`)** | **Yes (Offline `Ed25519 + ML-DSA-87` on IIS)** | Immutable `dm-verity` JSON |
| 9 | Immutable security hardening floor | Admin can weaken many defaults | **Yes (Hardening Floor Validator)** | **Yes (Hardening Floor Validator)** | **Yes (Hardening Floor Validator)** | **Yes** |
| 10 | Org CA + `802.1X` RADIUS + DoH (`ONC`) | Yes | Yes (Gateway G1 CA + DoH + ONC) | **Yes (Synology CA + RADIUS + ONC)** | **Yes (AD CS CA + NPS RADIUS + ONC)** | Quad9 DoH only |
| 11 | Managed Zero Trust / VPN tunnels | Partner extensions / VPN | **Yes (Cloudflare WARP / WireGuard)** | Yes (WireGuard / site VPN) | Yes (RRAS IKEv2 / WireGuard) | Manual only |
| 12 | Ephemeral vaults & Managed Guest Sessions | Yes | Yes (`PrepareEphemeralVault`) | Yes (`PrepareEphemeralVault`) | Yes (`PrepareEphemeralVault`) | Guest session (owner toggle) |
| 13 | Single-App PWA Kiosk mode | Yes | Yes (`kiosk_pwa` + watchdog) | Yes (`kiosk_pwa` + watchdog) | Yes (`kiosk_pwa` + watchdog) | No |
| 14 | Local LAN OTA mirror & version pinning | Google Update cache server | Offutt CDN/R2 + policy pinning | **Yes (Synology Web Station Offutt mirror + PQC)** | **Yes (IIS + DFSR branch mirror + PQC)** | Direct `offutt.ca` |
| 15 | Privacy-bounded telemetry & audit logs | Google Admin console (broad telemetry) | Worker + D1 + Analytics Engine + R2 + DEX | **Yes (Log Center TLS `6514` + optional `offutt-fleet`)** | **Yes (SIEM TLS `6514` / Win Event Log via `offutt-fleet`)** | **Zero telemetry** |
| 16 | Bounded remote lifecycle actions | Remote wipe / reboot / disable | **Yes (5 offline PQC-signed actions)** | **Yes (5 offline PQC-signed actions)** | **Yes (5 offline PQC-signed actions)** | Local owner only |
| 17 | USBGuard org peripheral allowlisting | USB device policies | Yes (`rules.d/90-enterprise.conf`) | Yes (`rules.d/90-enterprise.conf`) | Yes (`rules.d/90-enterprise.conf`) | Base boot-HID policy |
| 18 | On-device transparency inspector | `chrome://policy` (partial) | Yes (`chrome://titanium-management`) | Yes (`chrome://titanium-management`) | Yes (`chrome://titanium-management`) | Yes (shows `unmanaged`) |

---

## 10. Phased Implementation Roadmap & Verification Gates (Waves 1–5)

| Wave | Scope & Workstream IDs | Target Repos | Deterministic & KVM Verification Gate |
| :---: | :--- | :--- | :--- |
| **Wave 1** | Interactive Local User Account Creation (`PATCH-IDENT-ASH`), Device Owner key setup, optional TPM 2.0 PIN (`le_credentials`), remove reliance on `dev-autologin` outside CI | `TitaniumOS` | `verify-repo.py`, `run-tests.sh --strict`, KVM Boot 1–3 (`profiles/base --swtpm`) creating local owner + secondary user + PIN unlock + reboot persistence + zero outbound sockets |
| **Wave 2** | `titanium-entd` core pure-Rust crate, `minijail0` + `seccomp-bpf` + SELinux domain, `offutt-ctl` offline signing (`titanium-enroll-v1`, `titanium-policy-v1`, `titanium-action-v1`), Hardening Floor Validator, static `Tier A` Synology Web Station / Windows IIS policy fetch | `TitaniumOS`, `Offutt` | `cargo test` + `cargo clippy -- -D warnings`, fuzzing on JSON/envelope parsers, negative tests rejecting single-sig/expired/floor-weakening bundles, zero network activity when `unmanaged` |
| **Wave 3** | Unified `OIDC + PKCE` (Cloudflare Access, Synology SSO, AD FS) + pure-Rust `LDAPS 636` (`ad_memberof` w/ multi-DC failover, `IN_CHAIN`, UAC checks & `rfc2307_posix`) + `persistent`/`ephemeral`/`managed_guest`/`kiosk_pwa` vaults + `chapsd` PKCS#11 mTLS (Cloudflare/Synology/AD CS) | `TitaniumOS`, `Offutt` | Live lab test against Cloudflare Access, Synology DSM 7.2+ SSO/Directory/LDAP, and Windows Server AD DS/AD FS/AD CS; verify StartTLS/389 rejection, disabled/locked UAC block, and `REVOKE_AUTH_LEASE` |
| **Wave 4** | Org CA / `802.1X` (Synology RADIUS & Windows NPS) / WARP-WireGuard-IKEv2 / DoH ONC provisioning + `@enterprise_allowed_endpoints` `nftables` set + USBGuard `90-enterprise.conf` + `PATCH-OTA-MIRROR` local Synology/IIS+DFSR Offutt mirror & maintenance windows | `TitaniumOS`, `Offutt` | KVM + VLAN lab verifying guest `crosvm` RFC1918 block remains intact while host reaches NAS/DC/IIS/NPS `443/636/6514`; `update_engine` PQC/SHA-512 verification against local mirror + tampered-mirror rejection |
| **Wave 5** | Telemetry/monitoring pipelines (`RFC 5424` TLS `6514` -> Synology Log Center or SIEM, Cloudflare `titanium-fleet-ingest` Worker/D1/R2/AE, `offutt-fleet` container & Windows Service w/ `TitaniumOS-Enterprise` Event Log), bounded lifecycle actions (`5/5` + receipts), and `chrome://titanium-management` inspector | `TitaniumOS`, `Offutt`, Cloudflare infra | Live end-to-end receipt verification for all 5 bounded actions, wrong-EK/replay rejection, PII allowlist audit, Windows Event Log ingestion test, and clean-room cross-host verification + owner Tier-3 approval before GA |
