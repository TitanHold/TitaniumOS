//! `titanium-entd` binary entry point with strict `management_mode = unmanaged` fast-exit.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use titanium_entd::config::{DaemonConfig, StartupDecision};

const DEFAULT_CONFIG_PATH: &str = "/var/lib/titaniumos-ent/enrolled.json";

fn parse_config_path() -> PathBuf {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" {
            if let Some(val) = args.next() {
                return PathBuf::from(val);
            }
        }
    }
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

fn main() -> ExitCode {
    let config_path = parse_config_path();
    match DaemonConfig::load_or_unmanaged(&config_path) {
        StartupDecision::FastExitUnmanaged { reason } => {
            // Strict ADR-ENT-001 fast exit: zero sockets, zero outbound network, zero timers.
            let _ = reason;
            ExitCode::SUCCESS
        }
        StartupDecision::RunManaged(cfg) => {
            // Wave 2a foundation binary exits cleanly after validating config state;
            // long-running sync loop lands in Wave 2b / Wave 3.
            let _ = (cfg.management_mode.as_str(), cfg.org_id.as_deref());
            ExitCode::SUCCESS
        }
    }
}
