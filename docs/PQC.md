# Post-Quantum Cryptography (PQC) Strategy — TitaniumOS & Offutt

TitaniumOS (`amd64-titanium`) and **Offutt** (`offutt.ca`) combine **hybrid post-quantum signatures**, **post-quantum TLS 1.3 key exchange**, and **256-bit symmetric/hash hygiene** to defend against both **"Harvest Now, Decrypt Later" (HNDL)** surveillance and future **Cryptographically Relevant Quantum Computers (CRQCs)**.

## 1. Threat Model & Cryptographic Rationale

| Quantum Attack Model | Classical Impact | TitaniumOS / Offutt Mitigation |
| :--- | :--- | :--- |
| **Harvest Now, Decrypt Later (Shor on ECDHE/RSA TLS)** | Recorded TLS 1.2/1.3 handshakes decrypted once a CRQC exists | Managed policy forces **`PostQuantumKeyAgreementEnabled: true`** (`X25519MLKEM768` / FIPS 203 ML-KEM-768) + `SSLVersionMin: "tls1.2"` + **`EncryptedClientHello`**; `offutt.ca` edge prefers `X25519MLKEM768` |
| **Shor on OTA Signing Keys (Ed25519 / RSA)** | Forged update catalogs or malicious images signed after key recovery | Offutt schema v2 enforces **mandatory hybrid dual signatures**: classical **Ed25519** + NIST FIPS 204 **ML-DSA-87** (Category 5) on both `SignedCatalogEnvelope` and every payload (`RSA-4096` retained for `update_engine` `MetadataSignatureRsa`) |
| **Grover / BHT on Digests & Symmetric Ciphers** | Effective symmetric/preimage security roughly halved ($2^{128} \to 2^{64}$ on 128-bit primitives) | Payload manifests add streaming **SHA-512**; Linux 6.6 Kconfig enables **SHA-512**, **SHA-3**, **AES-XTS**, and **ChaCha20-Poly1305** while disabling legacy `MD4`, `DES`, `3DES`, `Blowfish`, `CAST5/6`, and `ARC4` |

## 2. Implemented Layers

### A. Offutt Hybrid Update Signatures (`schema_version = 2`)

- **Key Hierarchy (`scripts/generate-keys.sh` / `offutt-ctl keygen`)**:
  - `offutt-ed25519.{key,pub}` — Classical Ed25519 signing authority
  - `offutt-mldsa87.{key,pub}` — NIST FIPS 204 **ML-DSA-87** (~256-bit PQ security via pure-Rust `fips204`)
  - `update-payload-key.{pem,pub.pem}` — RSA-4096 (`MetadataSignatureRsa`) for upstream `update_engine` compatibility
- **Domain Separation & Dual Verification**:
  - `SignedCatalogEnvelope` computes both `signature_ed25519` (`key_id`) and context-bound `signature_ml_dsa_87` (`offutt-catalog-v2`, `pqc_key_id`). Both must verify before `offutt-server` serves Omaha v3 responses or reloads on `SIGHUP`.
  - Every `PayloadArtifact` ships streaming **SHA-256 + SHA-512** digests and dual `payload_signature_ed25519` + `payload_signature_ml_dsa_87` (`offutt-payload-pqc-v1` context), exposed on `/api/v1/catalog.json`, `/api/v1/channels/{channel}/latest`, and Omaha `<action OffuttSha512="..." OffuttSignatureEd25519="..." OffuttSignatureMlDsa87="..."/>`.
  - Device sysroot configuration (`/etc/update_engine.conf` + `0002-update-engine-offutt-pinning.patch`) pins `/usr/share/update_engine/offutt-mldsa87.pub` inside the `dm-verity` root filesystem with `REQUIRE_PQC_HYBRID_SIG=true`.

### B. Chromium TLS 1.3 & ECH (`titaniumos-browser-policy`)

- `overlay-amd64-titanium/chromeos-base/titaniumos-browser-policy/files/titaniumos-hardening.json` sets:
  - `"PostQuantumKeyAgreementEnabled": true` — enables hybrid `X25519MLKEM768` in BoringSSL TLS 1.3.
  - `"SSLVersionMin": "tls1.2"` — blocks legacy SSL/TLS 1.0/1.1 downgrades.
- `chrome_dev.conf` enables `--enable-features=EncryptedClientHello` so SNI metadata is encrypted when supported by TLS 1.3 DoH/HTTPS records (paired with Quad9 DNS-over-HTTPS).

### C. Kernel Crypto Hygiene (`kernel/configs/titaniumos-amd64-hardening.config`)

- Explicitly enables 256-bit / PQ-margin algorithms (`CONFIG_CRYPTO_SHA512=y`, `CONFIG_CRYPTO_SHA3=y`, `CONFIG_CRYPTO_AES=y`, `CONFIG_CRYPTO_XTS=y`, `CONFIG_CRYPTO_CHACHA20POLY1305=y`).
- Explicitly disables broken and sub-128-bit legacy ciphers (`MD4`, `DES`, `DES3_EDE_X86_64`, `BLOWFISH`, `CAST5`, `CAST6`, `ARC4`).

## 3. Hardware & Platform Boundaries (Honest Caveats)

- **UEFI Secure Boot (`PK`/`KEK`/`db`) & ChromiumOS `vboot`**: Commodity x86_64 UEFI firmware verifies RSA Authenticode (`db`) and `vboot` checks RSA-4096 firmware/kernel keyblocks because standard UEFI ROMs on `amd64-generic` do not yet ship ML-DSA or LMS/XMSS verification in firmware. TitaniumOS relies on `RSA-4096` + TPM 2.0 measured boot + `dm-verity` until upstream UEFI/coreboot firmware standardizes PQC boot verification.
- **Key Generation Requirement**: OpenSSL `< 3.5` lacks native `ML-DSA-87` keygen. Air-gapped release operators generate `offutt-mldsa87.{key,pub}` via `scripts/generate-keys.sh --offutt-ctl /path/to/offutt-ctl` (which uses pure-Rust `fips204`) or OpenSSL `>= 3.5`.
- **Verification**: Run `python3 scripts/verify-repo.py` (CI-enforced) and verify offline release bundles with `offutt-ctl verify-catalog --mldsa87-pubkey ...` and `offutt-ctl verify-payload --mldsa87-sig ... --expected-sha512 ...`.
