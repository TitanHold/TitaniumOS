#!/usr/bin/env python3
# Copyright (c) 2026 Andrew D. Paolucci
"""Fail-closed check that a TitaniumOS root filesystem carries no OTA test trust overrides.

The dev-only end-to-end OTA test (docs/OTA-E2E-TEST-DESIGN.md, section 2) installs a test CA and an
/etc/hosts entry for offutt.ca. Neither may ever reach a base, appliance or release image. Run this
against a mounted (read-only) root filesystem:

    python3 scripts/check-ota-test-ca.py --rootfs /mnt/rootfs [--fingerprint <sha256-hex> ...]

It fails (exit 1) when:
  * any certificate under usr/share/chromeos-ca-certificates (the store update_engine trusts,
    kCACertificatesPath) or etc/ssl/certs contains the test CA common name, or matches a given
    SHA-256 DER fingerprint (PEM files, PEM bundles and DER files are all checked);
  * etc/hosts maps offutt.ca or any *.offutt.ca name.

Symlinks are resolved inside the root filesystem, never on the host. Stdlib only.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import os
import re
import sys
from pathlib import Path, PurePosixPath

TEST_CA_COMMON_NAME = "TitaniumOS OTA Test CA"
CA_DIRS = ("usr/share/chromeos-ca-certificates", "etc/ssl/certs")
MAX_CERT_FILE_BYTES = 8 * 1024 * 1024
MAX_SYMLINK_HOPS = 16

_PEM_BLOCK = re.compile(
    rb"-----BEGIN (?:TRUSTED )?CERTIFICATE-----\s*(.+?)\s*-----END (?:TRUSTED )?CERTIFICATE-----",
    re.DOTALL,
)


def resolve_in_root(root: Path, rel: PurePosixPath) -> Path | None:
    """Resolve `rel` inside `root`, following symlinks as the image would (absolute targets are
    re-rooted at `root`). Returns None for dangling links, loops, or paths that escape `root`."""
    parts = list(rel.parts)
    resolved: list[str] = []
    hops = 0
    while parts:
        part = parts.pop(0)
        if part in ("", "/", "."):
            continue
        if part == "..":
            if resolved:
                resolved.pop()
            continue
        candidate = root.joinpath(*resolved, part)
        if candidate.is_symlink():
            hops += 1
            if hops > MAX_SYMLINK_HOPS:
                return None
            target = PurePosixPath(os.readlink(candidate))
            if target.is_absolute():
                resolved = []
                parts = list(target.parts[1:]) + parts
            else:
                parts = list(target.parts) + parts
            continue
        resolved.append(part)
    path = root.joinpath(*resolved)
    return path if path.exists() else None


def certificate_ders(data: bytes) -> list[bytes]:
    """Return the DER bodies in `data`: every PEM certificate block, or the file itself if it has
    no PEM blocks and looks like DER (starts with an ASN.1 SEQUENCE)."""
    ders: list[bytes] = []
    for match in _PEM_BLOCK.finditer(data):
        body = b"".join(match.group(1).split())
        try:
            ders.append(base64.b64decode(body, validate=True))
        except (binascii.Error, ValueError):
            ders.append(body)  # Keep it searchable even if malformed.
    if not ders and data[:1] == b"\x30":
        ders.append(data)
    return ders


def scan_ca_store(root: Path, fingerprints: set[str]) -> list[str]:
    problems: list[str] = []
    marker = TEST_CA_COMMON_NAME.encode("utf-8")
    for ca_dir in CA_DIRS:
        base_rel = PurePosixPath(ca_dir)
        base = resolve_in_root(root, base_rel)
        if base is None or not base.is_dir():
            continue

        visited_dirs: set[tuple[int, int]] = set()
        stack: list[tuple[PurePosixPath, Path]] = [(base_rel, base)]
        while stack:
            dir_rel, resolved_dir = stack.pop()
            try:
                dir_stat = resolved_dir.stat()
            except OSError as exc:
                problems.append(f"{dir_rel}: cannot stat CA store directory ({exc}); failing closed")
                continue
            dir_id = (dir_stat.st_dev, dir_stat.st_ino)
            if dir_id in visited_dirs:
                continue
            visited_dirs.add(dir_id)

            try:
                names = sorted(os.listdir(resolved_dir))
            except OSError as exc:
                problems.append(f"{dir_rel}: cannot list CA store directory ({exc}); failing closed")
                continue

            subdirs: list[tuple[PurePosixPath, Path]] = []
            for name in names:
                rel = dir_rel / name
                raw_entry = resolved_dir / name
                target = resolve_in_root(root, rel)
                if target is None:
                    if raw_entry.is_symlink():
                        problems.append(f"{rel}: unresolved or looping symlink inside CA store; failing closed")
                    continue
                if target.is_dir():
                    subdirs.append((rel, target))
                    continue
                if not target.is_file():
                    continue
                try:
                    file_size = target.stat().st_size
                except OSError as exc:
                    problems.append(f"{rel}: cannot stat certificate file ({exc}); failing closed")
                    continue
                if file_size > MAX_CERT_FILE_BYTES:
                    problems.append(
                        f"{rel}: certificate file larger than {MAX_CERT_FILE_BYTES} bytes; refusing to trust it unchecked"
                    )
                    continue
                try:
                    data = target.read_bytes()
                except OSError as exc:
                    problems.append(f"{rel}: cannot read certificate file ({exc}); failing closed")
                    continue
                if marker in data:
                    problems.append(f"{rel}: contains the OTA test CA name '{TEST_CA_COMMON_NAME}'")
                    continue
                for der in certificate_ders(data):
                    if marker in der:
                        problems.append(
                            f"{rel}: certificate subject or issuer is the OTA test CA '{TEST_CA_COMMON_NAME}'"
                        )
                        break
                    digest = hashlib.sha256(der).hexdigest()
                    if digest in fingerprints:
                        problems.append(f"{rel}: certificate matches OTA test CA fingerprint {digest}")
                        break
            stack.extend(reversed(subdirs))
    return problems


def scan_hosts(root: Path) -> list[str]:
    target = resolve_in_root(root, PurePosixPath("etc/hosts"))
    if target is None or not target.is_file():
        return []
    problems: list[str] = []
    for lineno, raw in enumerate(target.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        names = [n.lower().rstrip(".") for n in line.split()[1:]]
        for name in names:
            if name == "offutt.ca" or name.endswith(".offutt.ca"):
                problems.append(f"etc/hosts:{lineno}: overrides '{name}' ({raw.strip()})")
    return problems


def scan_test_helpers(root: Path) -> list[str]:
    problems: list[str] = []
    for rel_str in ("etc/init/titaniumos-ota-e2e-serial.conf",):
        target = resolve_in_root(root, PurePosixPath(rel_str))
        if target is not None and target.exists():
            problems.append(f"{rel_str}: dev-only OTA test serial helper is present")
    return problems


def scan_rootfs(root: Path, fingerprints: set[str] | None = None) -> list[str]:
    """Return every OTA test override found under `root` (empty list means clean)."""
    fps = {fp.strip().lower().replace(":", "") for fp in (fingerprints or set())}
    return scan_ca_store(root, fps) + scan_hosts(root) + scan_test_helpers(root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rootfs", required=True, type=Path, help="mounted root filesystem to inspect")
    parser.add_argument(
        "--fingerprint",
        action="append",
        default=[],
        help="SHA-256 fingerprint (hex, colons allowed) of a test CA DER certificate; repeatable",
    )
    args = parser.parse_args(argv)
    root = args.rootfs
    if not root.is_dir():
        print(f"ERROR: --rootfs is not a directory: {root}", file=sys.stderr)
        return 2
    has_ca_dir = any(
        (resolved := resolve_in_root(root, PurePosixPath(d))) is not None and resolved.is_dir()
        for d in CA_DIRS
    )
    etc_dir = resolve_in_root(root, PurePosixPath("etc"))
    if not has_ca_dir and (etc_dir is None or not etc_dir.is_dir()):
        print(f"ERROR: {root} does not look like a root filesystem (no etc/ or CA store)", file=sys.stderr)
        return 2
    for raw_fp in args.fingerprint:
        cleaned = raw_fp.strip().replace(":", "")
        if len(cleaned) != 64 or not all(ch in "0123456789abcdefABCDEF" for ch in cleaned):
            print(f"ERROR: invalid SHA-256 --fingerprint {raw_fp!r} (expected 64 hex chars, colons allowed)", file=sys.stderr)
            return 2
    problems = scan_rootfs(root, set(args.fingerprint))
    if problems:
        for problem in problems:
            print(f"SECURITY ERROR: {problem}", file=sys.stderr)
        print(f"OTA test override check FAILED for {root} ({len(problems)} finding(s)).", file=sys.stderr)
        return 1
    print(f"[OK] No OTA test CA or offutt.ca hosts override in {root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
