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
        base = root / ca_dir
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames.sort()
            for name in sorted(filenames):
                entry = Path(dirpath) / name
                rel = PurePosixPath(entry.relative_to(root).as_posix())
                target = resolve_in_root(root, rel)
                if target is None or not target.is_file():
                    continue
                if target.stat().st_size > MAX_CERT_FILE_BYTES:
                    problems.append(f"{rel}: certificate file larger than {MAX_CERT_FILE_BYTES} bytes; refusing to trust it unchecked")
                    continue
                data = target.read_bytes()
                if marker in data:
                    problems.append(f"{rel}: contains the OTA test CA name '{TEST_CA_COMMON_NAME}'")
                    continue
                for der in certificate_ders(data):
                    if marker in der:
                        problems.append(f"{rel}: certificate subject or issuer is the OTA test CA '{TEST_CA_COMMON_NAME}'")
                        break
                    digest = hashlib.sha256(der).hexdigest()
                    if digest in fingerprints:
                        problems.append(f"{rel}: certificate matches OTA test CA fingerprint {digest}")
                        break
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


def scan_rootfs(root: Path, fingerprints: set[str] | None = None) -> list[str]:
    """Return every OTA test override found under `root` (empty list means clean)."""
    fps = {fp.lower().replace(":", "") for fp in (fingerprints or set())}
    return scan_ca_store(root, fps) + scan_hosts(root)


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
    if not any((root / d).is_dir() for d in CA_DIRS) and not (root / "etc").is_dir():
        print(f"ERROR: {root} does not look like a root filesystem (no etc/ or CA store)", file=sys.stderr)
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
