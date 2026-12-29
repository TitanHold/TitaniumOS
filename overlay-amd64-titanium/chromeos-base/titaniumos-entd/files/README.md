# titaniumos-entd overlay packaging stub

Packaging stub for the pure-Rust `titanium-entd` daemon (`crates/titanium-entd`).

- Strict unmanaged default (`ADR-ENT-001`): `titanium-entd.conf` exits cleanly in
  `pre-start` unless `/var/lib/titaniumos-ent/enrolled.json` exists and is non-empty.
- Runs isolated under `minijail0` as `titanium-ent:titanium-ent` with `-c 0`, `--uts`,
  `titanium-entd-seccomp.policy` (W^X, `AF_NETLINK` restricted to `NETLINK_ROUTE`,
  `execve`/`execveat`/`fork`/`vfork` blocked), and read-only rootfs.
- Core crate modules (14): `actions`, `config`, `envelope`, `fetcher`, `hardening`,
  `ipc`, `ldaps`, `network`, `oidc`, `policy`, `runtime`, `syslog_tls`, `telemetry`,
  and `usbguard`.
- Legacy C enterprise stacks (`chromeos-base/authpolicyd`, `chromeos-base/smbprovider`,
  `chromeos-base/smbfs`) remain permanently masked in `profiles/base/package.mask`.
