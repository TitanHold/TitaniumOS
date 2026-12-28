//! `titanium-entd` binary entry point with strict `management_mode = unmanaged` fast-exit.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;
use titanium_entd::config::{DaemonConfig, StartupDecision};
use titanium_entd::ipc::{RuntimePaths, SpoolActionExecutor};
use titanium_entd::policy::SubjectContext;
use titanium_entd::runtime::{run_daemon_loop, DEFAULT_SYNC_INTERVAL_SECS_FALLBACK};

const DEFAULT_CONFIG_PATH: &str = "/var/lib/titaniumos-ent/enrolled.json";
const DEFAULT_OS_VERSION: &str = "0.0.0.0";

fn read_os_version() -> String {
    std::fs::read_to_string("/etc/lsb-release")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|ln| ln.strip_prefix("CHROMEOS_RELEASE_VERSION="))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_OS_VERSION.to_string())
}

fn read_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "titaniumos".to_string())
}

struct CliArgs {
    config_path: PathBuf,
    state_dir: Option<PathBuf>,
    run_dir: Option<PathBuf>,
    usbguard_path: Option<PathBuf>,
    sync_interval_secs: u64,
    once: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut state_dir = None;
    let mut run_dir = None;
    let mut usbguard_path = None;
    let mut sync_interval_secs = DEFAULT_SYNC_INTERVAL_SECS_FALLBACK;
    let mut once = false;

    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config") => {
                let val = args.next().ok_or("--config requires a path argument")?;
                config_path = PathBuf::from(val);
            }
            Some("--state-dir") => {
                let val = args.next().ok_or("--state-dir requires a path argument")?;
                state_dir = Some(PathBuf::from(val));
            }
            Some("--run-dir") => {
                let val = args.next().ok_or("--run-dir requires a path argument")?;
                run_dir = Some(PathBuf::from(val));
            }
            Some("--usbguard-path") => {
                let val = args
                    .next()
                    .ok_or("--usbguard-path requires a path argument")?;
                usbguard_path = Some(PathBuf::from(val));
            }
            Some("--sync-interval") => {
                let val = args
                    .next()
                    .and_then(|v| v.to_str().map(str::to_owned))
                    .ok_or("--sync-interval requires a numeric seconds argument")?;
                sync_interval_secs = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --sync-interval value '{val}'"))?;
            }
            Some("--once") => {
                once = true;
            }
            other => {
                return Err(format!(
                    "unknown argument: {}",
                    other.unwrap_or("<non-utf8>")
                ));
            }
        }
    }
    Ok(CliArgs {
        config_path,
        state_dir,
        run_dir,
        usbguard_path,
        sync_interval_secs,
        once,
    })
}

fn main() -> ExitCode {
    let cli = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("titanium-entd: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let cfg = match DaemonConfig::load_or_unmanaged(&cli.config_path) {
        StartupDecision::FastExitUnmanaged { reason } => {
            // Strict ADR-ENT-001 fast exit: zero sockets, zero outbound network, zero timers.
            let _ = reason;
            return ExitCode::SUCCESS;
        }
        StartupDecision::RunManaged(cfg) => cfg,
    };

    let mut paths = RuntimePaths::production(cli.config_path.clone());
    if let Some(sd) = cli.state_dir.as_deref() {
        let usb = cli
            .usbguard_path
            .clone()
            .unwrap_or_else(|| paths.usbguard_dropin_path.clone());
        let rd = cli
            .run_dir
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new("/run/titaniumos"));
        paths = RuntimePaths::from_roots(sd, rd, usb);
    } else if let Some(rd) = cli.run_dir.as_deref() {
        let usb = cli
            .usbguard_path
            .clone()
            .unwrap_or_else(|| rd.join("usbguard/90-enterprise.conf"));
        paths = RuntimePaths::from_roots(std::path::Path::new("/var/lib/titaniumos-ent"), rd, usb);
        paths.state_path = PathBuf::from("/var/lib/titaniumos-ent/state/state.json");
    }
    if let Some(usb) = cli.usbguard_path {
        paths.usbguard_dropin_path = usb;
    }
    paths.enrolled_config_path = cli.config_path;

    let subject = SubjectContext {
        device_id: cfg.device_id.unwrap_or_default(),
        ..SubjectContext::default()
    };
    let mut executor = SpoolActionExecutor::new(paths.action_spool_dir.clone());
    let os_version = read_os_version();
    let hostname = read_hostname();
    match run_daemon_loop(
        &paths,
        &subject,
        &mut executor,
        &os_version,
        &hostname,
        cli.sync_interval_secs,
        cli.once,
    ) {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("titanium-entd error: {err}");
            ExitCode::FAILURE
        }
    }
}
