"""Tests for the loopback-only OTA TLS terminator (scripts/gcp/ota_tls_proxy.py)."""

from __future__ import annotations

import http.server
import importlib.util
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


proxy_mod = _load(REPO_ROOT / "scripts/gcp/ota_tls_proxy.py", "ota_tls_proxy")
guard_mod = _load(REPO_ROOT / "scripts/check-ota-test-ca.py", "check_ota_test_ca_for_proxy")


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = b'{"service":"update2","path":"' + self.path.encode() + b'"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


class EndpointTests(unittest.TestCase):
    def test_only_loopback_endpoints_are_accepted(self) -> None:
        self.assertEqual(proxy_mod.parse_loopback_endpoint("127.0.0.1:443"), ("127.0.0.1", 443))
        self.assertEqual(proxy_mod.parse_loopback_endpoint("[::1]:0"), ("::1", 0))
        for bad in ("0.0.0.0:443", "10.0.2.2:443", "offutt.ca:443", "localhost:443", "127.0.0.1", "127.0.0.1:70000"):
            with self.assertRaises(ValueError, msg=bad):
                proxy_mod.parse_loopback_endpoint(bad)

    def test_cli_refuses_public_listen_address(self) -> None:
        rc = proxy_mod.main(["serve", "--listen", "0.0.0.0:8443", "--upstream", "127.0.0.1:1",
                             "--cert", "x", "--key", "y"])
        self.assertEqual(rc, 2)

    def test_pipe_refuses_non_loopback_upstream(self) -> None:
        self.assertEqual(proxy_mod.main(["pipe", "--upstream", "0.0.0.0:443"]), 2)
        self.assertEqual(proxy_mod.main(["pipe", "--upstream", "10.0.2.2:443"]), 2)


@unittest.skipUnless(shutil.which("openssl"), "requires the openssl CLI")
class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.pki = proxy_mod.make_test_pki(Path(cls._tmp.name) / "pki")
        cls.upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.upstream.serve_forever, daemon=True).start()
        cls.proxy = proxy_mod.OtaTlsProxy(
            ("127.0.0.1", 0), ("127.0.0.1", cls.upstream.server_address[1]),
            cls.pki["leaf_cert"], cls.pki["leaf_key"], idle_timeout=5,
        ).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proxy.stop()
        cls.upstream.shutdown()
        cls.upstream.server_close()
        cls._tmp.cleanup()

    def _client_ctx(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=str(self.pki["ca_cert"]))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def test_https_request_for_offutt_ca_reaches_upstream(self) -> None:
        with (
            socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5) as raw,
            self._client_ctx().wrap_socket(raw, server_hostname="offutt.ca") as tls,
        ):
            tls.sendall(b"GET /service/update2 HTTP/1.1\r\nHost: offutt.ca\r\nConnection: close\r\n\r\n")
            data = b""
            while chunk := tls.recv(4096):
                data += chunk
        self.assertIn(b"200", data.split(b"\r\n", 1)[0])
        self.assertIn(b'"path":"/service/update2"', data)

    def test_strict_openssl_eof_receives_close_notify(self) -> None:
        ctx = self._client_ctx()
        ctx.options &= ~getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
        with (
            socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5) as raw,
            ctx.wrap_socket(raw, server_hostname="offutt.ca") as tls,
        ):
            tls.sendall(b"GET /payloads/test.bin HTTP/1.1\r\nHost: offutt.ca\r\nConnection: close\r\n\r\n")
            data = b""
            while chunk := tls.recv(4096):
                data += chunk
        self.assertIn(b"200", data.split(b"\r\n", 1)[0])

    def test_leaf_is_only_valid_for_offutt_ca(self) -> None:
        with (
            socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5) as raw,
            self.assertRaises(ssl.SSLCertVerificationError),
        ):
            self._client_ctx().wrap_socket(raw, server_hostname="evil.example")

    def test_untrusting_client_rejects_the_test_ca(self) -> None:
        ctx = ssl.create_default_context()  # system roots only, as on a release image
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        with (
            socket.create_connection(("127.0.0.1", self.proxy.port), timeout=5) as raw,
            self.assertRaises(ssl.SSLCertVerificationError),
        ):
            ctx.wrap_socket(raw, server_hostname="offutt.ca")

    def test_private_keys_are_owner_only(self) -> None:
        for key in (self.pki["ca_key"], self.pki["leaf_key"]):
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600, key)
        self.assertEqual(stat.S_IMODE(self.pki["ca_cert"].parent.stat().st_mode), 0o700)

    def test_release_guard_detects_this_test_ca(self) -> None:
        # The CA the harness generates is exactly what check-ota-test-ca.py must refuse in release images.
        self.assertEqual(proxy_mod.TEST_CA_COMMON_NAME, guard_mod.TEST_CA_COMMON_NAME)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / "usr/share/chromeos-ca-certificates"
            store.mkdir(parents=True)
            (root / "etc").mkdir()
            shutil.copy(self.pki["ca_cert"], store / "ota-test.pem")
            self.assertTrue(guard_mod.scan_rootfs(root))

    @unittest.skipIf(os.name == "nt", "POSIX socketpair/fd select test")
    def test_pipe_subcommand_handles_multiple_sequential_tls_connections(self) -> None:
        ctx = self._client_ctx()
        ctx.options &= ~getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)
        script = str(REPO_ROOT / "scripts/gcp/ota_tls_proxy.py")
        for idx in range(3):
            sp_client, sp_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                proc = subprocess.Popen(
                    [sys.executable, script, "pipe", "--upstream", f"127.0.0.1:{self.proxy.port}"],
                    stdin=sp_child,
                    stdout=sp_child,
                    stderr=sp_child,
                )
                sp_child.close()
                with ctx.wrap_socket(sp_client, server_hostname="offutt.ca") as tls:
                    path = f"/service/update2/{idx}"
                    req = f"GET {path} HTTP/1.1\r\nHost: offutt.ca\r\nConnection: close\r\n\r\n".encode("ascii")
                    tls.sendall(req)
                    data = b""
                    while chunk := tls.recv(4096):
                        data += chunk
                self.assertIn(b"200", data.split(b"\r\n", 1)[0])
                self.assertIn(f'"path":"{path}"'.encode("ascii"), data)
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                sp_client.close()


if __name__ == "__main__":
    unittest.main()
