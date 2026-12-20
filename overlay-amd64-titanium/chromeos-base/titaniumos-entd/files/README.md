# titaniumos-entd overlay packaging stub

Packaging stub for the pure-Rust `titanium-entd` daemon (`crates/titanium-entd`).

- Strict unmanaged default (`ADR-ENT-001`): `titanium-entd.conf` exits cleanly in
  `pre-start` unless `/var/lib/titaniumos-ent/enrolled.json` exists and is non-empty.
- Runs isolated under `minijail0` as `titanium-ent:titanium-ent` with
  `titanium-entd-seccomp.policy` and read-only rootfs.
- Legacy C enterprise stacks (`chromeos-base/authpolicyd`, `chromeos-base/smbprovider`,
  `chromeos-base/smbfs`) remain permanently masked in `profiles/base/package.mask`.
