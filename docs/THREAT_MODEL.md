# TitaniumOS Threat Model

## Protected Assets & Adversaries

TitaniumOS is designed to defend x86_64 (`amd64-generic`) systems against:

1. **Untrusted Web & Document Content**: Malicious JavaScript, WASM, WebGL/WebGPU shaders, media parsers, and site-cross-origin side-channel attacks targeting the Chromium renderer or GPU process.
2. **Physical Cold-Boot / Evil-Maid Tampering**: Offline disk modification of rootfs/kernel partitions, malicious PCIe/Thunderbolt/FireWire DMA peripherals, and unauthorized bootloader execution.
3. **Compromised Update Infrastructure or Network MitM**: Compromised CDN/origin servers serving tampered images, replay/freeze attacks withholding security updates, or rollback attacks offering vulnerable older releases.
4. **Hostile Local Networks & Compromised Guest VMs**: Untrusted public Wi-Fi tracking via persistent MAC addresses, unsolicited inbound connections, or compromised Linux/crosvm workloads probing RFC1918 LAN devices or host services.
5. **Ambient Telemetry & Account Correlation**: Unwanted device fingerprinting, RLZ partner codes, crash dump exfiltration, and forced Google cloud identity linkage.

## Core Security Guarantees & Limitations

- **Guarantees**:
  - Any single-bit modification to the root partition is rejected by `dm-verity` (`dm_verity.error_behavior=eio`).
  - Unsigned or mis-signed EFI kernels fail UEFI Secure Boot when owner `PK`/`KEK`/`db` keys are enrolled and third-party/Microsoft CAs are removed.
  - Even if the online `offutt-server` host is compromised, attackers cannot mint valid updates without the offline RSA-4096 & Ed25519 keys, and cannot freeze updates indefinitely past `expires_at`.
  - V8 JIT is disabled across untrusted websites by default (`DefaultJavaScriptJitSetting = 2`), removing a primary class of browser RCE exploits.
- **Honest Non-Goals / Hardware Caveats**:
  - `amd64-generic` targets diverse x86_64 PCs rather than Google Titan-C hardware; verified boot strength depends on the user's UEFI firmware properly enforcing custom `PK`/`KEK`/`db` enrollment, locking SPI flash, and enabling TPM 2.0 + Intel VT-d / AMD-Vi IOMMU.
  - Compromised hardware firmware (Intel ME / AMD PSP / proprietary EC) below the UEFI Trust Root lies outside the OS software boundary.
