# Post-Quantum Cryptography (PQC) Strategy — TitaniumOS & Offutt

TitaniumOS (`amd64-titanium`) and **Offutt** (`offutt.ca`) combine **hybrid post-quantum signatures**, **post-quantum TLS 1.3 key exchange**, and **256-bit symmetric/hash hygiene** to defend against both **"Harvest Now, Decrypt Later" (HNDL)** surveillance and future **Cryptographically Relevant Quantum Computers (CRQCs)**.

## 1. Threat Model & Cryptographic Rationale

| Quantum Attack Model | Classical Impact | TitaniumOS / Offutt Mitigation |
| :--- | :--- | :--- |
| **Harvest Now, Decrypt Later (Shor on ECDHE/RSA TLS)** | Recorded TLS 1.2/1.3 handshakes decrypted once a CRQC exists | Managed policy forces **`PostQuantumKeyAgreementEnabled: true`** (`X25519MLKEM768` / FIPS 203 ML-KEM-768) + `SSLVersionMin: "tls1.2"` + **`EncryptedClientHello`**; `offutt.ca` edge prefers `X25519MLKEM768` |
| **Shor on OTA Signing Keys (Ed25519 / RSA)** | Forged update catalogs or malicious images signed after key recovery | Offutt schema v3 (`schema_version = 3`) enforces **mandatory hybrid dual signatures**: classical **Ed25519** + NIST FIPS 204 **ML-DSA-87** (Category 5) on both `SignedCatalogEnvelope` and every payload (`RSA-4096` retained for `update_engine` `MetadataSignatureRsa`) |
| **Grover / BHT on Digests & Symmetric Ciphers** | Effective symmetric/preimage security roughly halved ($2^{128} \to 2^{64}$ on 128-bit primitives) | Offutt payload manifests compute streaming **SHA-256 + SHA-512** and cryptographically bind both digests in the offline-signed **ML-DSA-87** v2 payload signature, while on-device `update_engine` performs dual **SHA-256 + SHA-512** streaming verification (`Sha512HashCalculator` + `update-state-offutt-sha-512-context`) against both `hash_sha256` and `OffuttSha512`; Linux 6.6 Kconfig enables **SHA-512**, **SHA-3**, **AES-XTS**, and **ChaCha20-Poly1305** while disabling legacy `MD4`, `DES`, `3DES`, `Blowfish`, `CAST5/6`, and `ARC4` |

## 2. Implemented Layers

### A. Offutt Hybrid Update Signatures & Release Signing (`schema_version = 3`)

- **Key Hierarchy (`scripts/generate-keys.sh` / `offutt-ctl keygen`)**:
  - `offutt-ed25519.{key,pub}` — Classical Ed25519 catalog/payload signing authority
  - `offutt-mldsa87.{key,pub}` — NIST FIPS 204 **ML-DSA-87** (Category 5, ~256-bit PQ security via pure-Rust `fips204`)
  - `update-payload-key.{pem,pub.pem}` — **RSA-4096** minimum (`MetadataSignatureRsa`, `2048`-bit RSA prohibited) for `update_engine` / `delta_generator` compatibility
  - `release/{id_ecdsa,id_ecdsa.pub,allowed_signers}` — **OpenSSH ECDSA P-521** (`ecdsa-sha2-nistp521`, ~256-bit classical security) for factory/disk images (`titaniumos-<ver>-amd64-titanium.bin.sig`) and full OTA payloads (`titaniumos-<ver>-full.bin.sig`)
  - `vboot/{root_key,recovery_key,kernel_data_key}` — **RSA-8192** (`root_key`, `recovery_key`) and **RSA-4096** (`kernel_data_key`) with **SHA-512** (`futility create --hash_alg 3`)
- **Keys at Rest (`scripts/encrypt-keys.sh`)**:
  - Private PKCS#8 keys (`uefi/`, `vboot/`, `offutt/update-payload-key.pem`, and OpenSSL-compatible `offutt-ed25519.key`) are encrypted at rest inside `/dev/shm` tmpfs using **PKCS#8 `scrypt` + AES-256** (`openssl pkcs8 -topk8 -scrypt`), and OpenSSH `release/id_ecdsa` uses OpenSSH new format + `bcrypt` (`ssh-keygen -p -o -a 100` via a temporary `0700` `SSH_ASKPASS` helper in `/dev/shm`, without passing passphrases on `argv`). Before moving encrypted keys back onto disk when encrypting previously plaintext keys, `encrypt-keys.sh` overwrites plaintext files in-place (`shred -u` or `dd if=/dev/urandom`). Raw FIPS 204 `offutt-mldsa87.key` (and `offutt-ctl`-generated RFC 5958 v2 `offutt-ed25519.key`, as well as keys on CoW/SSD storage) must live on full-disk encrypted offline storage (such as LUKS2).
  - `build-image.sh` keeps `update-payload-key.pem` on the host during signing and never stages it inside `cros_sdk` or `.cache/`.
- **Domain Separation & Dual Verification**:
  - `SignedCatalogEnvelope` computes both `signature_ed25519` (`key_id`) and context-bound `signature_ml_dsa_87` (`offutt-catalog-v2`, `pqc_key_id`). Both must verify before `offutt-server` serves Omaha v3 responses or reloads on `SIGHUP`.
  - Every `PayloadArtifact` ships streaming **SHA-256 + SHA-512** digests and dual `payload_signature_ed25519` + `payload_signature_ml_dsa_87` (v2: `offutt-payload-v2:` / `offutt-payload-pqc-v2` context, binding app ID, board, channel, target version and delta source version), exposed on `/api/v1/catalog.json`, `/api/v1/channels/{channel}/latest`, and Omaha `<action OffuttSha512="..." OffuttSignatureEd25519="..." OffuttSignatureMlDsa87="..."/>`. On-device `update_engine` performs dual **SHA-256 + SHA-512** streaming verification of downloaded payload bytes using `Sha512HashCalculator` (with resume state persisted in `update-state-offutt-sha-512-context`), checking both the signed SHA-256 hash (`hash_sha256`) and the signed SHA-512 digest (`OffuttSha512`), while `Offutt`'s offline-signed ML-DSA-87 v2 payload signature cryptographically binds both digests (and `offutt-ctl` / `offutt-server` verify the full streaming SHA-512 payload digest offline and at publish/serve time). Full factory/disk images also emit a detached `<image>.offutt.sig.json` (`ML-DSA-87 + Ed25519 + RSA-4096 + SHA-512`) alongside `<image>.sig` (`ecdsa-sha2-nistp521`).
  - The catalog also carries an offline-signed freshness statement (`offutt-freshness-v1` context over app ID, board, epoch and expiry) that Offutt attaches to every Omaha `<updatecheck>` as `OffuttEpoch`, `OffuttExpires`, `OffuttFreshnessEd25519` and `OffuttFreshnessMlDsa87`; `update_engine` verifies it on every response, including "noupdate".
  - Device sysroot configuration (`/etc/titaniumos/update_engine.conf` + `0002-update-engine-offutt-pinning.patch`) pins `/usr/share/update_engine/offutt-mldsa87.pub` inside the `dm-verity` root filesystem with `REQUIRE_PQC_HYBRID_SIG=true`.
- **Kernel Module Signing**: Linux 6.6 builds enforce `CONFIG_MODULE_SIG_FORCE=y` + `CONFIG_MODULE_SIG_ALL=y` with ephemeral **RSA-4096 + SHA-512** (`CONFIG_MODULE_SIG_SHA512=y`).

### B. Chromium TLS 1.3 & ECH (`titaniumos-browser-policy`)

- `overlay-amd64-titanium/chromeos-base/titaniumos-browser-policy/files/titaniumos-hardening.json` sets:
  - `"PostQuantumKeyAgreementEnabled": true` — enables hybrid `X25519MLKEM768` in BoringSSL TLS 1.3.
  - `"SSLVersionMin": "tls1.2"` — blocks legacy SSL/TLS 1.0/1.1 downgrades.
- `chrome_dev.conf` enables `--enable-features=EncryptedClientHello` so SNI metadata is encrypted when supported by TLS 1.3 DoH/HTTPS records (paired with Quad9 DNS-over-HTTPS).

### C. Kernel Crypto Hygiene (`kernel/configs/titaniumos-amd64-hardening.config`)

- Explicitly enables 256-bit / PQ-margin algorithms (`CONFIG_CRYPTO_SHA512=y`, `CONFIG_CRYPTO_SHA3=y`, `CONFIG_CRYPTO_AES=y`, `CONFIG_CRYPTO_XTS=y`, `CONFIG_CRYPTO_CHACHA20POLY1305=y`).
- Explicitly disables broken and sub-128-bit legacy ciphers (`MD4`, `DES`, `DES3_EDE_X86_64`, `BLOWFISH`, `CAST5`, `CAST6`, `ARC4`).

## 3. Hardware & Platform Boundaries (Honest Caveats)

- **UEFI Secure Boot (`PK`/`KEK`/`db`)**: Commodity x86_64 UEFI firmware verifies RSA Authenticode (`db`) because standard UEFI ROMs do not yet ship ML-DSA or LMS/XMSS verification in firmware. TitaniumOS enforces `RSA-4096` for UEFI `PK`/`KEK`/`db` + TPM 2.0 measured boot + `dm-verity`, while upgrading `vboot` root/recovery keys to `RSA-8192 + SHA-512` and OTA/release artifacts to `ML-DSA-87 + Ed25519 + ECDSA P-521 + RSA-4096`.
- **Key Generation Requirement**: OpenSSL `< 3.5` lacks native `ML-DSA-87` keygen. Air-gapped release operators generate `offutt-mldsa87.{key,pub}` via `scripts/generate-keys.sh --offutt-ctl /path/to/offutt-ctl` (which uses pure-Rust `fips204`) or OpenSSL `>= 3.5`.
- **Verification**: Run `python3 scripts/verify-repo.py` (CI-enforced), verify release images offline with `ssh-keygen -Y verify -f allowed_signers -I release@titaniumos.org -n titaniumos-images -s <artifact>.sig < <artifact>`, and verify Offutt bundles with `offutt-ctl verify-catalog --mldsa87-pubkey ...` and `offutt-ctl verify-payload --mldsa87-sig ... --expected-sha512 ...`.
