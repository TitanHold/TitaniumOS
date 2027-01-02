#!/usr/bin/env python3
# Copyright (c) 2026 Andrew D. Paolucci
"""Loopback-only TLS terminator for the dev-only end-to-end OTA test (docs/OTA-E2E-TEST-DESIGN.md).

offutt-server has no TLS listener, but the patched update_engine only talks HTTPS to offutt.ca. In the
OTA test the guest reaches this proxy through QEMU guestfwd; the proxy presents a leaf for
DNS:offutt.ca signed by an ephemeral test CA and forwards plain TCP to offutt-server on loopback.

    # one-time PKI for a test run (CA + leaf, private keys mode 0600 in a 0700 directory)
    python3 scripts/gcp/ota_tls_proxy.py make-pki --out-dir "$TMP/ota-pki"
    # serve
    python3 scripts/gcp/ota_tls_proxy.py serve --listen 127.0.0.1:0 --upstream 127.0.0.1:8080 \\
        --cert "$TMP/ota-pki/leaf.pem" --key "$TMP/ota-pki/leaf.key"

Both endpoints must be loopback addresses: this is test infrastructure, never a public service.
The test CA's common name is TEST_CA_COMMON_NAME, which scripts/check-ota-test-ca.py refuses in any
release, base or appliance root filesystem. Stdlib only (plus the openssl CLI for make-pki).
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

TEST_CA_COMMON_NAME = "TitaniumOS OTA Test CA"
LEAF_DNS_NAME = "offutt.ca"
BUFFER_SIZE = 64 * 1024


def parse_loopback_endpoint(value: str) -> tuple[str, int]:
    host, sep, port_s = value.rpartition(":")
    if not sep:
        raise ValueError(f"expected HOST:PORT, got {value!r}")
    host = host.strip("[]")
    try:
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError(f"{host} is not a loopback address; the OTA proxy is loopback-only")
    except ValueError as exc:
        if "loopback" in str(exc):
            raise
        raise ValueError(f"{host!r} must be a literal loopback IP (127.0.0.1 or ::1)") from exc
    port = int(port_s)
    if not 0 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return host, port


def make_test_pki(out_dir: Path, days: int = 2) -> dict[str, Path]:
    """Create an ephemeral test CA and a leaf for DNS:offutt.ca with the openssl CLI."""
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(out_dir, 0o700)
    ca_key, ca_crt = out_dir / "ca.key", out_dir / "ca.pem"
    leaf_key, leaf_csr, leaf_crt = out_dir / "leaf.key", out_dir / "leaf.csr", out_dir / "leaf.pem"
    ext = out_dir / "leaf.ext"
    old_umask = os.umask(0o077)
    try:

        def run(*args: str) -> None:
            subprocess.run(["openssl", *args], check=True, capture_output=True)

        run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key))
        run(
            "req", "-x509", "-new", "-key", str(ca_key), "-sha256", "-days", str(days),
            "-subj", f"/CN={TEST_CA_COMMON_NAME}",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-out", str(ca_crt),
        )
        run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(leaf_key))
        run("req", "-new", "-key", str(leaf_key), "-subj", f"/CN={LEAF_DNS_NAME}", "-out", str(leaf_csr))
        ext.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{LEAF_DNS_NAME},DNS:www.{LEAF_DNS_NAME}\n",
            encoding="utf-8",
        )
        run(
            "x509", "-req", "-in", str(leaf_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
            "-CAcreateserial", "-sha256", "-days", str(days), "-extfile", str(ext), "-out", str(leaf_crt),
        )
    finally:
        os.umask(old_umask)
    for key in (ca_key, leaf_key):
        os.chmod(key, 0o600)
    return {"ca_cert": ca_crt, "ca_key": ca_key, "leaf_cert": leaf_crt, "leaf_key": leaf_key}


def _write_all_fd(fd: int, data: bytes, timeout: float) -> None:
    """Write every byte in `data` to `fd`, waiting on select() if `fd` is non-blocking."""
    view = memoryview(data)
    total = 0
    while total < len(view):
        try:
            written = os.write(fd, view[total:])
        except InterruptedError:
            continue
        except BlockingIOError:
            _, writable, errored = select.select([], [fd], [fd], timeout)
            if errored or not writable:
                raise OSError("timed out waiting for fd to become writable") from None
            continue
        if written <= 0:
            raise OSError(f"short write to fd {fd}: {written}")
        total += written


def pipe_fds_to_tcp(
    in_fd: int,
    out_fd: int,
    upstream: tuple[str, int],
    idle_timeout: float = 180.0,
    max_lifetime: float = 900.0,
) -> None:
    """Bridge `in_fd`/`out_fd` (stdin/stdout from QEMU guestfwd cmd:) to a loopback TCP upstream."""
    deadline = time.monotonic() + max_lifetime
    try:
        with socket.create_connection(upstream, timeout=idle_timeout) as sock:
            sock.settimeout(idle_timeout)
            read_fds: list[object] = [in_fd, sock]
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                readable, _, errored = select.select(read_fds, [], read_fds, min(idle_timeout, remaining))
                if errored or not readable:
                    return
                for src in readable:
                    if src == in_fd:
                        try:
                            data = os.read(in_fd, BUFFER_SIZE)
                        except (InterruptedError, BlockingIOError):
                            continue
                        if not data:
                            read_fds.remove(in_fd)
                            try:
                                sock.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            continue
                        sock.sendall(data)
                    else:
                        try:
                            data = sock.recv(BUFFER_SIZE)
                        except (InterruptedError, BlockingIOError):
                            continue
                        if not data:
                            return
                        write_timeout = min(idle_timeout, max(1.0, deadline - time.monotonic()))
                        _write_all_fd(out_fd, data, write_timeout)
    except OSError:
        return


def _pump(a: socket.socket, b: socket.socket, idle_timeout: float, max_lifetime: float = 900.0) -> None:
    sockets = [a, b]
    deadline = time.monotonic() + max_lifetime
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            # Drain any TLS socket that already holds decrypted bytes in OpenSSL's buffer
            # before blocking in select(), which only watches the raw kernel socket.
            pending_ready = [s for s in sockets if isinstance(s, ssl.SSLSocket) and s.pending() > 0]
            if pending_ready:
                readable = pending_ready
            else:
                readable, _, errored = select.select(sockets, [], sockets, min(idle_timeout, remaining))
                if errored or not readable:
                    return
            for src in readable:
                dst = b if src is a else a
                try:
                    data = src.recv(BUFFER_SIZE)
                except (ssl.SSLWantReadError, BlockingIOError):
                    continue
                if not data:
                    # Send a clean TLS close_notify when the plain-TCP upstream finishes first so
                    # strict OpenSSL 3 / libcurl clients without OP_IGNORE_UNEXPECTED_EOF do not fail
                    # with SSL_R_UNEXPECTED_EOF_WHILE_READING.
                    if isinstance(dst, ssl.SSLSocket):
                        try:
                            dst.settimeout(0.2)
                            dst.unwrap()
                        except (OSError, ssl.SSLError):
                            pass
                    return
                dst.sendall(data)
                # TLS may hold more decrypted bytes than select() can see on the raw socket.
                while isinstance(src, ssl.SSLSocket):
                    avail = src.pending()
                    if avail <= 0:
                        break
                    try:
                        more = src.recv(min(avail, BUFFER_SIZE))
                    except (ssl.SSLWantReadError, BlockingIOError):
                        break
                    if not more:
                        return
                    dst.sendall(more)
    except (OSError, ssl.SSLError):
        return


class OtaTlsProxy:
    """TLS listener that forwards each connection to a plain TCP upstream. Loopback only."""

    def __init__(self, listen: tuple[str, int], upstream: tuple[str, int], cert: Path, key: Path,
                 idle_timeout: float = 120.0, max_connections: int = 32, max_lifetime: float = 900.0) -> None:
        self.upstream = upstream
        self.idle_timeout = idle_timeout
        self.max_lifetime = max_lifetime
        self._slots = threading.BoundedSemaphore(max_connections)
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._ctx.load_cert_chain(str(cert), str(key))
        family = socket.AF_INET6 if ":" in listen[0] else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(listen)
        self._sock.listen(max(32, max_connections * 2))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self._sock.getsockname()[1]

    def _handle(self, raw: socket.socket) -> None:
        try:
            raw.settimeout(self.idle_timeout)
            with (
                self._ctx.wrap_socket(raw, server_side=True) as tls,
                socket.create_connection(self.upstream, timeout=self.idle_timeout) as up,
            ):
                _pump(tls, up, self.idle_timeout, max_lifetime=self.max_lifetime)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                raw.close()
            except OSError:
                pass
            self._slots.release()

    def serve_forever(self) -> None:
        self._sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):
                conn.close()
                continue
            try:
                threading.Thread(target=self._handle, args=(conn,), daemon=True).start()
            except Exception:
                try:
                    conn.close()
                except OSError:
                    pass
                self._slots.release()
                raise

    def start(self) -> OtaTlsProxy:
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        if self._thread:
            self._thread.join(timeout=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    pki = sub.add_parser("make-pki", help="create an ephemeral test CA and offutt.ca leaf")
    pki.add_argument("--out-dir", required=True, type=Path)
    pki.add_argument("--days", type=int, default=2)
    serve = sub.add_parser("serve", help="terminate TLS and forward to a loopback upstream")
    serve.add_argument("--listen", required=True, help="loopback HOST:PORT (port 0 picks a free port)")
    serve.add_argument("--upstream", required=True, help="loopback HOST:PORT of offutt-server")
    serve.add_argument("--cert", required=True, type=Path)
    serve.add_argument("--key", required=True, type=Path)
    serve.add_argument("--idle-timeout", type=float, default=120.0)
    serve.add_argument("--max-connections", type=int, default=32)
    pipe = sub.add_parser("pipe", help="bridge stdin/stdout to a loopback TCP upstream (for QEMU guestfwd cmd:)")
    pipe.add_argument("--upstream", required=True, help="loopback HOST:PORT of OtaTlsProxy")
    pipe.add_argument("--idle-timeout", type=float, default=180.0)
    pipe.add_argument("--max-lifetime", type=float, default=900.0)
    args = parser.parse_args(argv)

    if args.cmd == "make-pki":
        paths = make_test_pki(args.out_dir, args.days)
        for name, path in paths.items():
            print(f"{name}={path}")
        return 0

    if args.cmd == "pipe":
        try:
            upstream = parse_loopback_endpoint(args.upstream)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        # libslirp's fork_exec dups the guest socketpair onto fd 0, 1, and 2, so silence stderr
        # before bridging bytes to avoid corrupting the guest TLS stream.
        with open(os.devnull, "wb") as dn:
            os.dup2(dn.fileno(), 2)
        try:
            pipe_fds_to_tcp(0, 1, upstream, idle_timeout=args.idle_timeout, max_lifetime=args.max_lifetime)
        except (OSError, KeyboardInterrupt):
            pass
        return 0

    try:
        listen = parse_loopback_endpoint(args.listen)
        upstream = parse_loopback_endpoint(args.upstream)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    proxy = OtaTlsProxy(listen, upstream, args.cert, args.key, args.idle_timeout, args.max_connections)
    print(f"LISTENING {listen[0]}:{proxy.port} -> {upstream[0]}:{upstream[1]}", flush=True)
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
