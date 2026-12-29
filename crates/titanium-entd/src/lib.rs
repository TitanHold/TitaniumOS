//! Pure-Rust sovereign enterprise daemon core for TitaniumOS.
//!
//! Enforces strict zero-telemetry unmanaged defaults (`ADR-ENT-001`),
//! zero unsafe code, hybrid `Ed25519 + FIPS 204 ML-DSA-87` envelope verification
//! (`ADR-ENT-003`), the immutable hardening floor (`ADR-ENT-007`), deterministic
//! policy layering with atomic writes, strict USBGuard drop-in validation, and
//! pinned TLS 1.3 static `Tier A` HTTPS fetching.

#![forbid(unsafe_code)]

pub mod actions;
pub mod config;
pub mod envelope;
pub mod fetcher;
pub mod hardening;
pub mod ipc;
pub mod ldaps;
pub mod network;
pub mod oidc;
pub mod policy;
pub mod runtime;
pub mod syslog_tls;
pub mod telemetry;
pub mod usbguard;
