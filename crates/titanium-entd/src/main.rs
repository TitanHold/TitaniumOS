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

struct CliArgs {
    config_path: PathBuf,
    state_dir: Option<PathBuf>,
    run_dir: Option<PathBuf>,
    sync_interval_secs: u64,
    once: bool,
}

fn parse_args() -> CliArgs {
    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut state_dir = None;
    let mut run_dir = None;
    let mut sync_interval_secs = DEFAULT_SYNC_INTERVAL_SECS_FALLBACK;
    let mut once = false;

    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config") => {
                if let Some(val) = args.next() {
                    config_path = PathBuf::from(val);
                }
            }
            Some("--state-dir") => {
                if let Some(val) = args.next() {
                    state_dir = Some(PathBuf::from(val));
                }
            }
            Some("--run-dir") => {
                if let Some(val) = args.next() {
                    run_dir = Some(PathBuf::from(val));
                }
            }
            Some("--sync-interval") => {
                if let Some(val) = args.next().and_then(|v| v.to_str().map(str::to_owned)) {
                    if let Ok(parsed) = val.parse::<u64>() {
                        sync_interval_secs = parsed;
                    }
                }
            }
            Some("--once") => {
                once = true;
            }
            _ => {}
        }
    }
    CliArgs {
        config_path,
        state_dir,
        run_dir,
        sync_interval_secs,
        once,
    }
}

fn main() -> ExitCode {
    let cli = parse_args();
    let cfg = match DaemonConfig::load_or_unmanaged(&cli.config_path) {
        StartupDecision::FastExitUnmanaged { reason } => {
            // Strict ADR-ENT-001 fast exit: zero sockets, zero outbound network, zero timers.
            let _ = reason;
            return ExitCode::SUCCESS;
        }
        StartupDecision::RunManaged(cfg) => cfg,
    };

    let mut paths = match (cli.state_dir.as_deref(), cli.run_dir.as_deref()) {
        (Some(sd), Some(rd)) => RuntimePaths::from_roots(
            sd,
            rd,
            PathBuf::from("/etc/usbguard/rules.d/90-enterprise.conf"),
        ),
        _ => RuntimePaths::production(cli.config_path.clone()),
    };
    paths.enrolled_config_path = cli.config_path;

    let subject = SubjectContext {
        device_id: cfg.device_id.unwrap_or_default(),
        ..SubjectContext::default()
    };
    let mut executor = SpoolActionExecutor::new(paths.action_spool_dir.clone());
    match run_daemon_loop(
        &paths,
        &subject,
        &mut executor,
        DEFAULT_OS_VERSION,
        "titaniumos",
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
