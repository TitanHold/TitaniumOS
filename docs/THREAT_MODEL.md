# TitaniumOS Threat Model

## Protected Assets & Adversaries

TitaniumOS is designed to defend x86_64 (`amd64-generic`) systems against:

1. **Untrusted Web & Document Content**: Malicious JavaScript, WASM, PDFium XFA/V8 payloads, WebGL/WebGPU shaders, untrusted extensions, and cross-origin side-channel attacks targeting the Chromium renderer or GPU process.
2. **Physical Cold-Boot / Evil-Maid / BadUSB Tampering**: Offline disk modification of rootfs/kernel partitions, malicious PCIe/Thunderbolt/FireWire DMA peripherals, unauthorized USB storage/network dongles (blocked by `/etc/usbguard/rules.conf`), and unauthorized bootloader execution.
3. **Compromised Update Infrastructure or Network MitM**: Compromised CDN/origin servers serving tampered images, replay/freeze attacks withholding security updates, or rollback attacks offering vulnerable older releases.
4. **Hostile Local Networks & Compromised Guest VMs**: Untrusted public Wi-Fi tracking via persistent MAC addresses, unsolicited inbound connections, or compromised Linux/crosvm workloads probing RFC1918 LAN devices or host services.
5. **Ambient Telemetry, Probes, & Account Correlation**: Unwanted device fingerprinting, RLZ/Finch/PSM reporting, Google captive-portal & `tlsdate` network probes, crash dump exfiltration, and forced Google cloud identity linkage.
6. **"Harvest Now, Decrypt Later" & Future Quantum Cryptanalysis**: Passive recording of TLS traffic for future Shor decryption and future quantum forgery of classical OTA signing keys.

## Core Security Guarantees & Limitations

- **Guarantees**:
  - Any single-bit modification to the root partition is rejected by `dm-verity` (`dm_verity.error_behavior=eio`).
  - Unsigned or mis-signed EFI kernels fail UEFI Secure Boot when owner `PK`/`KEK`/`db` keys are enrolled and third-party/Microsoft CAs are removed.
  - Even if the online `offutt-server` host is compromised, attackers cannot mint valid updates without the offline RSA-4096, Ed25519, **and FIPS 204 ML-DSA-87** keys (checked against `/usr/share/update_engine/`).
  - `update_engine` verifies payload signatures that bind each payload to the device's own app ID, board, channel, target version and (for deltas) source version, and refuses any target that is not strictly newer than the running version. A compromised server cannot re-label an old signed payload as a new release.
  - Every Omaha response, including "noupdate", must carry an offline-signed freshness statement (catalog epoch and expiry). Devices refuse expired statements and epochs older than the highest they have seen, so a compromised or frozen server cannot replay old answers past `expires_at`.
  - Chromium enforces TLS 1.3 **`PostQuantumKeyAgreementEnabled`** (`X25519MLKEM768`) + **`EncryptedClientHello`** by policy, while Linux 6.6 removes legacy weak ciphers (`MD4`, `DES`, `ARC4`, `Blowfish`, `CAST`) in favor of `SHA-512`, `SHA-3`, `AES-XTS`, and `ChaCha20-Poly1305`. See [Post-Quantum Cryptography](PQC.md).
  - V8 JIT, PDFium V8/XFA, NaCl, and untrusted browser extensions are disabled by default (`DefaultJavaScriptJitSetting = 2`, `pdf_enable_v8 = false`, `ExtensionInstallBlocklist = ["*"]`), while `CONFIG_IA32_EMULATION` / `CONFIG_COMPAT` and `CONFIG_DEBUG_FS` are compiled out of the kernel.
- **Honest Non-Goals / Hardware Caveats**:
  - A network attacker can still block update checks entirely. The device cannot tell that apart from being offline; freshness only bounds how long stale answers are accepted. The highest-seen epoch lives in `update_engine` prefs, so a powerwash resets it (expiry still applies), and freshness depends on a roughly correct system clock.
  - `amd64-generic` targets diverse x86_64 PCs rather than Google Titan-C hardware; verified boot strength depends on the user's UEFI firmware properly enforcing custom `PK`/`KEK`/`db` enrollment, locking SPI flash, and enabling TPM 2.0 + Intel VT-d / AMD-Vi IOMMU.
  - Commodity x86_64 UEFI Secure Boot and ChromiumOS `vboot` currently rely on RSA firmware verification rather than PQC/stateful hash-based boot signatures; boot-chain post-quantum verification awaits vendor UEFI firmware standardization.
  - Compromised hardware firmware (Intel ME / AMD PSP / proprietary EC) below the UEFI Trust Root lies outside the OS software boundary.
