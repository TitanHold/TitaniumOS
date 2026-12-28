#!/usr/bin/env python3
# Copyright (c) 2026 Andrew D. Paolucci
"""Dev-profile-only end-to-end OTA KVM test stage (docs/OTA-E2E-TEST-DESIGN.md section 4).

Exercises the full offutt-ctl -> offutt-server -> ota_tls_proxy -> QEMU guestfwd (offutt.ca:443)
-> patched update_engine -> A/B slot switch -> reboot path, plus all five required negative checks:
  1. Downgrade (target == V_N refused on device)
  2. Expired freshness statement (expires_at <= guest wallclock refused on device)
  3. Relabelled payload (beta-signed v2 payload moved to stable channel refused on device)
  4. SHA-512 mismatch (gap-list F6: SHA-256 matches downloaded bytes, ML-DSA-87-signed SHA-512 wrong)
  5. Epoch rollback (valid N+2 catalog with epoch < persisted offutt-max-catalog-epoch refused)
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import http.server
import importlib.util
import json
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
APP_ID = "{717A4105-A3D6-46E2-9E41-717A41050001}"
BOARD = "amd64-titanium"
CATALOG_MLDSA_CONTEXT = b"offutt-catalog-v2"
FRESHNESS_MLDSA_CONTEXT = b"offutt-freshness-v1"
BOUND_PAYLOAD_MLDSA_CONTEXT = b"offutt-payload-pqc-v2"


def _load_proxy_mod():
    spec = importlib.util.spec_from_file_location("ota_tls_proxy", str(SCRIPT_DIR / "ota_tls_proxy.py"))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ota_tls_proxy"] = mod
    spec.loader.exec_module(mod)
    return mod


def free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


_MLDSA87_SIGNER_C = r"""
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static int read_exact(FILE* f, uint8_t* buf, size_t n) {
  size_t off = 0;
  while (off < n) {
    size_t r = fread(buf + off, 1, n - off, f);
    if (r == 0) return 0;
    off += r;
  }
  return 1;
}

int main(int argc, char** argv) {
  if (argc != 4) return 2;
  size_t sk_len = (size_t)strtoull(argv[1], NULL, 10);
  size_t ctx_len = (size_t)strtoull(argv[2], NULL, 10);
  size_t msg_len = (size_t)strtoull(argv[3], NULL, 10);
  uint8_t* sk = malloc(sk_len);
  uint8_t* ctx = malloc(ctx_len + 1);
  uint8_t* msg = malloc(msg_len ? msg_len : 1);
  if (!read_exact(stdin, sk, sk_len) || !read_exact(stdin, ctx, ctx_len) || !read_exact(stdin, msg, msg_len)) return 3;
  EVP_PKEY* pkey = EVP_PKEY_new_raw_private_key_ex(NULL, "ML-DSA-87", NULL, sk, sk_len);
  if (!pkey) return 4;
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
  EVP_SIGNATURE* alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-87", NULL);
  if (!pctx || !alg) return 5;
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, ctx, ctx_len);
  params[1] = OSSL_PARAM_construct_end();
  size_t sig_len = 0;
  if (EVP_PKEY_sign_message_init(pctx, alg, params) <= 0) return 6;
  if (EVP_PKEY_sign(pctx, NULL, &sig_len, msg, msg_len) <= 0) return 7;
  uint8_t* sig = malloc(sig_len);
  if (EVP_PKEY_sign(pctx, sig, &sig_len, msg, msg_len) <= 0) return 8;
  fwrite(sig, 1, sig_len, stdout);
  return 0;
}
"""


def _write_secret_file(path: Path, data: bytes) -> None:
    """Create a secret file with mode 0600 from creation time."""
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)


def _shred_and_unlink(path: Path) -> None:
    """Best-effort zero-overwrite before unlinking a temporary secret file."""
    try:
        if path.is_file():
            size = path.stat().st_size
            if size > 0:
                with open(path, "r+b") as fh:
                    fh.write(b"\x00" * size)
                    fh.flush()
                    os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


class MlDsa87CrosSdkSigner:
    """Compile the tiny OpenSSL 3.5 ML-DSA-87 signer binary once inside cros_sdk and reuse it."""

    def __init__(self, cros_root: str, mldsa_key_path: Path) -> None:
        self.cros_root = cros_root
        lines = [ln.strip() for ln in mldsa_key_path.read_text(encoding="utf-8").splitlines() if not ln.startswith("-----")]
        self._sk_raw = base64.b64decode("".join(lines))
        self._tmp_dir: Path | None = None
        self._compiled = False

    def __enter__(self) -> MlDsa87CrosSdkSigner:
        cache_dir = Path(self.cros_root) / ".cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        self._tmp_dir = Path(tempfile.mkdtemp(prefix="tios-mldsa-", dir=str(cache_dir)))
        os.chmod(self._tmp_dir, 0o700)
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        if self._tmp_dir is not None:
            shutil.rmtree(self._tmp_dir, ignore_errors=True)
            self._tmp_dir = None
        self._compiled = False

    def _ensure_compiled(self) -> str:
        assert self._tmp_dir is not None
        in_chroot = f"/mnt/host/source/.cache/{self._tmp_dir.name}"
        if not self._compiled:
            (self._tmp_dir / "s.c").write_text(_MLDSA87_SIGNER_C, encoding="utf-8")
            compile_cmd = (
                f"x86_64-cros-linux-gnu-clang --sysroot=/build/amd64-titanium "
                f"-O2 {in_chroot}/s.c -lcrypto -o {in_chroot}/s"
            )
            subprocess.run(["cros_sdk", "--", "bash", "-c", compile_cmd], cwd=self.cros_root, check=True, capture_output=True)
            self._compiled = True
        return in_chroot

    def sign(self, message: bytes, context: bytes) -> str:
        assert self._tmp_dir is not None
        in_chroot = self._ensure_compiled()
        in_path = self._tmp_dir / "in.bin"
        sig_path = self._tmp_dir / "sig.bin"
        _write_secret_file(in_path, self._sk_raw + context + message)
        try:
            run_cmd = (
                f"/build/amd64-titanium/lib64/ld-linux-x86-64.so.2 "
                f"--library-path /build/amd64-titanium/usr/lib64:/build/amd64-titanium/lib64 "
                f"{in_chroot}/s {len(self._sk_raw)} {len(context)} {len(message)} "
                f"< {in_chroot}/in.bin > {in_chroot}/sig.bin"
            )
            subprocess.run(["cros_sdk", "--", "bash", "-c", run_cmd], cwd=self.cros_root, check=True, capture_output=True)
            return base64.b64encode(sig_path.read_bytes()).decode("ascii")
        finally:
            _shred_and_unlink(in_path)
            _shred_and_unlink(sig_path)


def sign_mldsa87_raw_in_cros_sdk(cros_root: str, mldsa_key_path: Path, message: bytes, context: bytes) -> str:
    """Sign `message` with FIPS 204 ML-DSA-87 (`context`) using OpenSSL 3.5 inside cros_sdk."""
    with MlDsa87CrosSdkSigner(cros_root, mldsa_key_path) as signer:
        return signer.sign(message, context)


_ED25519_PKCS8_V2_PREFIX = bytes.fromhex("3051020101300506032b657004220420")
_ED25519_PKCS8_V2_PUB_TAG = bytes.fromhex("812100")
_ED25519_PKCS8_V1_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def _normalize_ed25519_pkcs8_pem(pem_text: str) -> str:
    """Normalize an 83-byte PKCS#8 v2 Ed25519 PEM (from ed25519-dalek) to 48-byte PKCS#8 v1 for OpenSSL."""
    lines = [ln.strip() for ln in pem_text.splitlines() if ln.strip() and not ln.startswith("-----")]
    if not lines:
        return pem_text
    try:
        der = base64.b64decode("".join(lines), validate=True)
    except Exception:
        return pem_text
    if (
        len(der) == 83
        and der.startswith(_ED25519_PKCS8_V2_PREFIX)
        and der[48:51] == _ED25519_PKCS8_V2_PUB_TAG
    ):
        v1_der = _ED25519_PKCS8_V1_PREFIX + der[16:48]
        b64 = base64.b64encode(v1_der).decode("ascii")
        return f"-----BEGIN PRIVATE KEY-----\n{b64}\n-----END PRIVATE KEY-----\n"
    return pem_text


def sign_ed25519_openssl(ed25519_key_path: Path, message: bytes) -> str:
    """Sign `message` with a PKCS#8 Ed25519 private key via the OpenSSL CLI (`-rawin`)."""
    with tempfile.TemporaryDirectory(prefix="tios-ed25519-") as td:
        os.chmod(td, 0o700)
        key_path = Path(td) / "ed25519.pem"
        key_bytes = _normalize_ed25519_pkcs8_pem(ed25519_key_path.read_text(encoding="utf-8")).encode("utf-8")
        _write_secret_file(key_path, key_bytes)
        msg_path = Path(td) / "msg.bin"
        sig_path = Path(td) / "sig.bin"
        msg_path.write_bytes(message)
        try:
            subprocess.run(
                [
                    "openssl", "pkeyutl", "-sign",
                    "-inkey", str(key_path),
                    "-rawin",
                    "-in", str(msg_path),
                    "-out", str(sig_path),
                ],
                check=True,
                capture_output=True,
            )
            return base64.b64encode(sig_path.read_bytes()).decode("ascii")
        finally:
            _shred_and_unlink(key_path)


def build_offutt_v2_pqc_message(
    sha256_bytes: bytes,
    sha512_bytes: bytes,
    size: int,
    app_id: str,
    board: str,
    channel: str,
    target_version: str,
    source_version: str = "",
) -> bytes:
    out = bytearray(b"offutt-payload-pqc-v2:")
    out.extend(sha256_bytes)
    out.extend(sha512_bytes)
    out.extend(struct.pack("<Q", size))
    for field in (app_id.upper(), board.lower(), channel.lower(), target_version, source_version):
        fb = field.encode("utf-8")
        out.extend(struct.pack("<H", len(fb)))
        out.extend(fb)
    return bytes(out)


def build_offutt_freshness_message(app_id: str, board: str, epoch: int, expires_at_unix: int) -> bytes:
    """Build exact `"offutt-freshness-v1:" || fields || epoch_le(u64) || expires_le(i64)` bytes."""
    out = bytearray(b"offutt-freshness-v1:")
    for field in (app_id.strip().upper(), board.strip().lower()):
        fb = field.encode("utf-8")
        out.extend(struct.pack("<H", len(fb)))
        out.extend(fb)
    out.extend(struct.pack("<Q", int(epoch)))
    out.extend(struct.pack("<q", int(expires_at_unix)))
    return bytes(out)


def parse_rfc3339_unix(ts: str) -> int:
    return int(dt.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp())


def mutate_expired_catalog(catalog: dict, now_utc: dt.datetime | None = None) -> dict:
    """Return a copy of `catalog` whose freshness window expired 2h ago while keeping expires_at > generated_at."""
    cat = json.loads(json.dumps(catalog))
    ref = now_utc or dt.datetime.now(dt.timezone.utc)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=dt.timezone.utc)
    else:
        ref = ref.astimezone(dt.timezone.utc)
    cat["generated_at"] = (ref - dt.timedelta(hours=26)).isoformat().replace("+00:00", "Z")
    cat["expires_at"] = (ref - dt.timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    return cat


def mutate_relabelled_catalog(catalog: dict) -> dict:
    """Move a beta-signed release entry onto the stable channel (keeping beta valid & empty)."""
    cat = json.loads(json.dumps(catalog))
    beta = cat["channels"]["beta"]
    stable = dict(beta)
    stable["name"] = "stable"
    cat["channels"]["stable"] = stable
    cat["channels"]["beta"] = {
        "name": "beta",
        "latest_version": None,
        "min_allowed_version": None,
        "releases": {},
    }
    return cat


def mutate_bad_sha512_catalog(
    catalog: dict,
    version_n1: str,
    sign_mldsa_fn,
    *,
    epoch: int = 3,
) -> dict:
    """Flip the ML-DSA-87-signed SHA-512 digest while keeping SHA-256 and payload bytes intact."""
    cat = json.loads(json.dumps(catalog))
    cat["epoch"] = int(epoch)
    releases = cat["channels"]["stable"]["releases"]
    if version_n1 not in releases:
        raise KeyError(f"version {version_n1!r} not found in stable releases: {sorted(releases)}")
    art = releases[version_n1]["full_payload"]
    real_sha256 = bytes.fromhex(art["sha256_hex"])
    real_sha512 = base64.b64decode(art["sha512_b64"])
    wrong_sha512 = bytes([real_sha512[0] ^ 0xFF]) + real_sha512[1:]
    pqc_msg = build_offutt_v2_pqc_message(
        real_sha256,
        wrong_sha512,
        int(art["size"]),
        cat.get("app_id", APP_ID),
        cat.get("board", BOARD),
        "stable",
        version_n1,
    )
    art["sha512_b64"] = base64.b64encode(wrong_sha512).decode("ascii")
    art["sha512_hex"] = wrong_sha512.hex()
    art["payload_signature_ml_dsa_87"] = sign_mldsa_fn(pqc_msg, BOUND_PAYLOAD_MLDSA_CONTEXT)
    return cat


def resign_catalog_envelope(
    envelope: dict,
    catalog: dict,
    sign_ed25519_fn,
    sign_mldsa_fn,
) -> dict:
    """Re-sign a modified schema-3 catalog envelope (catalog JSON + freshness statement)."""
    catalog_json = json.dumps(catalog, indent=2)
    catalog_bytes = catalog_json.encode("utf-8")
    expires_unix = parse_rfc3339_unix(catalog["expires_at"])
    fresh_msg = build_offutt_freshness_message(
        catalog["app_id"],
        catalog["board"],
        int(catalog["epoch"]),
        expires_unix,
    )
    updated = dict(envelope)
    updated["catalog_json"] = catalog_json
    updated["signature_ed25519"] = sign_ed25519_fn(catalog_bytes)
    updated["signature_ml_dsa_87"] = sign_mldsa_fn(catalog_bytes, CATALOG_MLDSA_CONTEXT)
    updated["freshness_signature_ed25519"] = sign_ed25519_fn(fresh_msg)
    updated["freshness_signature_ml_dsa_87"] = sign_mldsa_fn(fresh_msg, FRESHNESS_MLDSA_CONTEXT)
    return updated


def _prepare_offutt_keys(keys_dir: Path) -> tuple[dict[str, Path], Path | None]:
    """Return usable Offutt key paths, decrypting encrypted Ed25519/RSA keys in tmpfs if needed."""
    off = keys_dir / "offutt"
    paths = {
        "rsa_key": off / "update-payload-key.pem",
        "rsa_pub": off / "update-payload-key.pub.pem",
        "ed_key": off / "offutt-ed25519.key",
        "ed_pub": off / "offutt-ed25519.pub",
        "mldsa_key": off / "offutt-mldsa87.key",
        "mldsa_pub": off / "offutt-mldsa87.pub",
    }
    encrypted = [
        k for k in ("rsa_key", "ed_key")
        if paths[k].is_file() and "BEGIN ENCRYPTED PRIVATE KEY" in paths[k].read_text(encoding="utf-8", errors="replace")
    ]
    if not encrypted:
        return paths, None

    fd_val = os.environ.get("TITANIUMOS_KEY_PASSPHRASE_FD", "").strip()
    file_val = os.environ.get("TITANIUMOS_KEY_PASSPHRASE_FILE", "").strip()
    if fd_val and file_val:
        raise RuntimeError("Set only one of TITANIUMOS_KEY_PASSPHRASE_FD or TITANIUMOS_KEY_PASSPHRASE_FILE.")
    if not fd_val and not file_val:
        raise RuntimeError(f"Encrypted Offutt key(s) {encrypted} require TITANIUMOS_KEY_PASSPHRASE_FILE or _FD.")

    shm_dir = Path(os.environ.get("TITANIUMOS_SHM_DIR", "/dev/shm"))
    if shm_dir.is_dir() and os.access(shm_dir, os.W_OK):
        tmp_dir = Path(tempfile.mkdtemp(prefix="tios-ota-keys-", dir=str(shm_dir)))
    elif os.environ.get("TITANIUMOS_ALLOW_DISK_TMP", "false").lower() == "true":
        tmp_dir = Path(tempfile.mkdtemp(prefix="tios-ota-keys-"))
    else:
        raise RuntimeError(f"{shm_dir} is not writable; refusing to decrypt Offutt signing keys onto disk.")
    os.chmod(tmp_dir, 0o700)
    try:
        if fd_val:
            pass_lines = os.read(int(fd_val), 4096).splitlines()
            if not pass_lines or not pass_lines[0]:
                raise RuntimeError(f"TITANIUMOS_KEY_PASSPHRASE_FD={fd_val} supplied an empty passphrase.")
            pass_bytes = pass_lines[0]
            pass_file = tmp_dir / "passphrase"
            _write_secret_file(pass_file, pass_bytes + b"\n")
            passin = f"file:{pass_file}"
        else:
            passin = f"file:{file_val}"
        for k in encrypted:
            out_path = tmp_dir / paths[k].name
            fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            subprocess.run(
                ["openssl", "pkey", "-in", str(paths[k]), "-passin", passin, "-out", str(out_path)],
                check=True,
                capture_output=True,
            )
            os.chmod(out_path, 0o600)
            paths[k] = out_path
        return paths, tmp_dir
    except Exception:
        for p in tmp_dir.iterdir():
            if p.is_file():
                _shred_and_unlink(p)
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


class GuestSerialAgent:
    """Client for `/etc/init/titaniumos-ota-e2e-serial.conf` over QEMU's `/dev/ttyS1` UNIX socket."""

    def __init__(self, sock_path: str, timeout: float = 120.0) -> None:
        deadline = time.time() + timeout
        self.sock: socket.socket | None = None
        while time.time() < deadline:
            if os.path.exists(sock_path):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(5.0)
                try:
                    s.connect(sock_path)
                    self.sock = s
                    break
                except OSError:
                    s.close()
            time.sleep(0.25)
        if self.sock is None:
            raise RuntimeError(f"Timed out waiting for guest ttyS1 socket {sock_path}")
        self._buf = b""

    def wait_ready(self, timeout: float = 120.0) -> None:
        assert self.sock is not None
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                rc, out = self.run("echo READY", timeout=6.0)
                if rc == 0 and out.strip() == "READY":
                    return
            except TimeoutError:
                pass
            time.sleep(1.0)
        raise RuntimeError("Timed out waiting for guest serial agent on /dev/ttyS1")

    def run(self, cmd: str, timeout: float = 180.0) -> tuple[int, str]:
        assert self.sock is not None
        b64 = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
        self.sock.sendall(f"TIOS_CMD {b64}\n".encode("ascii"))
        deadline = time.time() + timeout
        while time.time() < deadline:
            while b"\n" in self._buf:
                raw_line, self._buf = self._buf.split(b"\n", 1)
                line = raw_line.decode("utf-8", errors="replace").strip()
                if line.startswith("TIOS_OUT "):
                    parts = line.split(" ", 2)
                    rc = int(parts[1])
                    body = base64.b64decode(parts[2]).decode("utf-8", errors="replace") if len(parts) > 2 and parts[2] else ""
                    return rc, body
            self.sock.settimeout(max(0.5, min(5.0, deadline - time.time())))
            try:
                chunk = self.sock.recv(8192)
                if not chunk:
                    raise TimeoutError("ttyS1 socket closed")
                self._buf += chunk
            except socket.timeout:
                continue
        raise TimeoutError(f"Timed out waiting for guest command: {cmd}")

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None


class OffuttLocalServer:
    """Manages an ephemeral loopback offutt-server instance for a single catalog."""

    def __init__(self, offutt_server_bin: str, keys_dir: Path, storage_dir: Path, work_dir: Path) -> None:
        self.bin = offutt_server_bin
        self.keys_dir = keys_dir
        self.storage_dir = storage_dir
        self.work_dir = work_dir
        self.port = free_loopback_port()
        self.proc: subprocess.Popen | None = None
        self._log_fh = None
        self._http_server: http.server.ThreadingHTTPServer | None = None
        self._http_thread: threading.Thread | None = None
        self.cfg_path = work_dir / "offutt-test.toml"
        self.log_path = work_dir / "offutt-server.log"

    def capture_update_xml(self, app_id: str, board: str, channel: str, client_version: str) -> bytes:
        """Query the live offutt-server with a synthetic older version to capture an authentic signed <updatecheck> XML."""
        req_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<request protocol="3.0" version="ChromeOSUpdateEngine-0.1.0.0" '
            'updaterversion="ChromeOSUpdateEngine-0.1.0.0" ismachine="1">'
            '<os version="Indy" platform="Chrome OS" sp="x86_64"/>'
            f'<app appid="{app_id}" version="{client_version}" track="{channel}-channel" board="{board}">'
            '<updatecheck/>'
            '</app></request>\n'
        ).encode("utf-8")
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/service/update2",
            data=req_xml,
            headers={"Content-Type": "application/xml; charset=utf-8"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.read()

    def start_static_xml(self, xml_bytes: bytes) -> None:
        """Serve a pre-captured signed Omaha XML response on loopback (e.g. compromised-server downgrade replay)."""
        self.stop()

        class _StaticOmahaHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Type", "application/xml; charset=utf-8")
                self.send_header("Content-Length", str(len(xml_bytes)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(xml_bytes)

            def log_message(self, _format: str, *_args) -> None:
                return

        class _ReusableHttpServer(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        srv = _ReusableHttpServer(("127.0.0.1", self.port), _StaticOmahaHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            deadline = time.time() + 5.0
            while time.time() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                        self._http_server = srv
                        self._http_thread = th
                        return
                except OSError:
                    time.sleep(0.05)
            raise RuntimeError("Timed out waiting for static XML replay server listener")
        except Exception:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)
            raise

    def start(self, catalog_path: Path, enforce_expiry: bool = True) -> None:
        self.stop()
        toml_txt = (
            "[server]\n"
            f'bind_addr = "127.0.0.1:{self.port}"\n'
            'public_base_url = "https://offutt.ca"\n\n'
            "[catalog]\n"
            f'path = "{catalog_path.as_posix()}"\n'
            f'ed25519_pubkey_path = "{(self.keys_dir / "offutt/offutt-ed25519.pub").as_posix()}"\n'
            f'ml_dsa_87_pubkey_path = "{(self.keys_dir / "offutt/offutt-mldsa87.pub").as_posix()}"\n\n'
            "[storage]\n"
            'backend = "local"\n'
            f'local_dir = "{self.storage_dir.as_posix()}"\n\n'
            "[security]\n"
            f"enforce_catalog_expiry = {'true' if enforce_expiry else 'false'}\n"
        )
        self.cfg_path.write_text(toml_txt, encoding="utf-8")
        self._log_fh = self.log_path.open("ab")
        try:
            self.proc = subprocess.Popen([self.bin, str(self.cfg_path)], stdout=self._log_fh, stderr=subprocess.STDOUT)
        except Exception:
            self._log_fh.close()
            self._log_fh = None
            raise
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"offutt-server exited ({self.proc.returncode}): {self.log_path.read_text(errors='replace')[-800:]}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    return
            except OSError:
                time.sleep(0.1)
        self.stop()
        raise RuntimeError("Timed out waiting for offutt-server listener")

    def stop(self) -> None:
        if self._http_server is not None:
            try:
                self._http_server.shutdown()
                self._http_server.server_close()
            except OSError:
                pass
            self._http_server = None
        if self._http_thread is not None:
            self._http_thread.join(timeout=5)
            self._http_thread = None
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None


def build_init_catalog_cmd(
    offutt_ctl: str,
    key_paths: dict[str, Path],
    catalog_path: Path,
    ttl_hours: int = 48,
) -> list[str]:
    return [
        offutt_ctl, "init-catalog",
        "--out", str(catalog_path),
        "--app-id", APP_ID,
        "--board", BOARD,
        "--ed25519-key", str(key_paths["ed_key"]),
        "--mldsa87-key", str(key_paths["mldsa_key"]),
        "--mldsa87-pubkey", str(key_paths["mldsa_pub"]),
        "--rsa-pubkey", str(key_paths["rsa_pub"]),
        "--ttl-hours", str(ttl_hours),
    ]


def build_publish_cmd(
    offutt_ctl: str,
    key_paths: dict[str, Path],
    catalog_path: Path,
    storage_dir: Path,
    payload_path: Path,
    version: str,
    channel: str = "stable",
    ttl_hours: int = 48,
) -> list[str]:
    return [
        offutt_ctl, "publish",
        "--catalog", str(catalog_path),
        "--storage-dir", str(storage_dir),
        "--file", str(payload_path),
        "--version", version,
        "--channel", channel,
        "--rsa-key", str(key_paths["rsa_key"]),
        "--ed25519-key", str(key_paths["ed_key"]),
        "--mldsa87-key", str(key_paths["mldsa_key"]),
        "--mldsa87-pubkey", str(key_paths["mldsa_pub"]),
        "--ttl-hours", str(ttl_hours),
    ]


def build_refresh_cmd(
    offutt_ctl: str,
    key_paths: dict[str, Path],
    catalog_path: Path,
    ttl_hours: int = 48,
) -> list[str]:
    return [
        offutt_ctl, "refresh-catalog",
        "--catalog", str(catalog_path),
        "--ed25519-key", str(key_paths["ed_key"]),
        "--mldsa87-key", str(key_paths["mldsa_key"]),
        "--mldsa87-pubkey", str(key_paths["mldsa_pub"]),
        "--ttl-hours", str(ttl_hours),
    ]


def _offutt_verify_catalog(offutt_ctl: str, key_paths: dict[str, Path], catalog_path: Path) -> None:
    subprocess.run(
        [
            offutt_ctl, "verify-catalog",
            "--catalog", str(catalog_path),
            "--pubkey", str(key_paths["ed_pub"]),
            "--mldsa87-pubkey", str(key_paths["mldsa_pub"]),
        ],
        check=True,
    )


def _offutt_publish(
    offutt_ctl: str,
    key_paths: dict[str, Path],
    catalog_path: Path,
    storage_dir: Path,
    payload_path: Path,
    version: str,
    channel: str = "stable",
    ttl_hours: int = 48,
) -> None:
    if not catalog_path.exists():
        subprocess.run(build_init_catalog_cmd(offutt_ctl, key_paths, catalog_path, ttl_hours=ttl_hours), check=True)
    subprocess.run(
        build_publish_cmd(
            offutt_ctl, key_paths, catalog_path, storage_dir, payload_path,
            version, channel=channel, ttl_hours=ttl_hours,
        ),
        check=True,
    )


def _offutt_refresh(offutt_ctl: str, key_paths: dict[str, Path], catalog_path: Path, ttl_hours: int = 48) -> None:
    subprocess.run(build_refresh_cmd(offutt_ctl, key_paths, catalog_path, ttl_hours=ttl_hours), check=True)


def _bump_catalog_to_epoch(
    offutt_ctl: str,
    key_paths: dict[str, Path],
    catalog_path: Path,
    target_epoch: int,
    ttl_hours: int = 48,
) -> None:
    while True:
        outer = json.loads(catalog_path.read_text(encoding="utf-8"))
        inner = json.loads(outer["catalog_json"])
        if int(inner["epoch"]) >= target_epoch:
            return
        _offutt_refresh(offutt_ctl, key_paths, catalog_path, ttl_hours=ttl_hours)


def _build_guestfwd_netdev(tls_port: int) -> str:
    """Build QEMU -netdev user arg using per-connection `cmd:` forwarding (not single-shot `-tcp:`)."""
    proxy_script = str(SCRIPT_DIR / "ota_tls_proxy.py")
    pipe_cmd = f"{sys.executable} {proxy_script} pipe --upstream 127.0.0.1:{tls_port}"
    escaped_cmd = pipe_cmd.replace(",", ",,")
    return f"user,id=n0,restrict=on,guestfwd=tcp:10.0.2.100:443-cmd:{escaped_cmd}"


def _launch_ota_qemu(
    ovmf_code: str,
    vars_fd: str,
    disk_path: str,
    qmp_sock: str,
    serial0_log: str,
    tty1_sock: str,
    tpm_sock: str,
    tls_port: int,
    stderr_log: str,
) -> tuple[subprocess.Popen, object]:
    use_kvm = os.path.exists("/dev/kvm")
    for sp in (qmp_sock, tty1_sock):
        if os.path.exists(sp):
            os.remove(sp)
    cmd = [
        "qemu-system-x86_64",
        *(["-enable-kvm", "-cpu", "host"] if use_kvm else ["-cpu", "max"]),
        "-machine", "q35",
        "-smp", "4",
        "-m", "4096",
        "-vga", "std",
        "-netdev", _build_guestfwd_netdev(tls_port),
        "-device", "virtio-net-pci,netdev=n0",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={vars_fd}",
        "-drive", f"if=virtio,format=qcow2,file={disk_path}",
        "-display", "none",
        "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        "-serial", f"file:{serial0_log}",
        "-serial", f"unix:{tty1_sock},server=on,wait=off",
        "-chardev", f"socket,id=chrtpm,path={tpm_sock}",
        "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
        "-device", "tpm-tis,tpmdev=tpm0",
    ]
    stderr_fh = open(stderr_log, "ab")
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=stderr_fh)
    except Exception:
        stderr_fh.close()
        raise
    return proc, stderr_fh


def _parse_current_op(status_text: str) -> str:
    op_line = next((ln for ln in status_text.splitlines() if ln.startswith("CURRENT_OP=")), "")
    return op_line.split("=", 1)[1].strip() if "=" in op_line else ""


def _guest_net_diag(agent: GuestSerialAgent) -> str:
    _, diag = agent.run(
        "echo '--- hosts ---'; cat /etc/hosts 2>&1 || true; "
        "echo '--- mounts ---'; grep hosts /proc/mounts 2>&1 || true; "
        "echo '--- ip ---'; ip -4 addr show scope global 2>&1 || true; ip route 2>&1 || true; "
        "echo '--- curl ---'; curl -sv --max-time 5 --capath /usr/share/chromeos-ca-certificates https://offutt.ca/healthz 2>&1 || true"
    )
    return diag


def _ensure_guest_offutt_hosts(agent: GuestSerialAgent) -> None:
    """Stop crosdns and unmount its /etc/hosts overlay if it hid 10.0.2.100 offutt.ca."""
    rc, out = agent.run(
        "if ! grep -qE '^10\\.0\\.2\\.100[[:space:]]+offutt\\.ca([[:space:]]|$)' /etc/hosts 2>/dev/null; then "
        "  stop crosdns >/dev/null 2>&1 || true; "
        "  umount /etc/hosts >/dev/null 2>&1 || umount -l /etc/hosts >/dev/null 2>&1 || true; "
        "  if ! grep -qE '^10\\.0\\.2\\.100[[:space:]]+offutt\\.ca([[:space:]]|$)' /etc/hosts 2>/dev/null; then "
        "    printf '\\n10.0.2.100 offutt.ca\\n' >> /etc/hosts 2>/dev/null || true; "
        "  fi; "
        "fi; "
        "grep -E '^10\\.0\\.2\\.100[[:space:]]+offutt\\.ca([[:space:]]|$)' /etc/hosts"
    )
    if rc != 0 or "10.0.2.100" not in out:
        _, extra = agent.run("cat /etc/hosts 2>&1 || true; mount | grep hosts 2>&1 || true; ip -4 addr 2>&1 || true")
        raise RuntimeError(f"Guest failed to resolve offutt.ca -> 10.0.2.100 (rc={rc}): {out}\n{extra}")


ACTIVE_UPDATE_OPS = frozenset({
    "UPDATE_STATUS_CHECKING_FOR_UPDATE",
    "UPDATE_STATUS_UPDATE_AVAILABLE",
    "UPDATE_STATUS_DOWNLOADING",
    "UPDATE_STATUS_VERIFYING",
    "UPDATE_STATUS_FINALIZING",
    "UPDATE_STATUS_UPDATED_NEED_REBOOT",
})
LARGE_TRANSFER_OPS = frozenset({
    "UPDATE_STATUS_DOWNLOADING",
    "UPDATE_STATUS_VERIFYING",
    "UPDATE_STATUS_FINALIZING",
})


def _error_event_pending(log_tail: str) -> bool:
    """Return True when update_engine logged 'Reporting the error event' without 'Error event sent.'."""
    return log_tail.rfind("Reporting the error event") > log_tail.rfind("Error event sent.")


def _wait_update_engine_idle(agent: GuestSerialAgent, timeout: float = 25.0) -> None:
    """Wait until update_engine reaches UPDATE_STATUS_IDLE and has no async error event in flight."""
    deadline = time.time() + timeout
    last_status = ""
    while time.time() < deadline:
        _, last_status = agent.run("update_engine_client --status 2>&1 || true")
        op = _parse_current_op(last_status)
        if op == "UPDATE_STATUS_IDLE":
            _, tail_log = agent.run("tail -n 40 /var/log/update_engine.log 2>/dev/null || true")
            if not _error_event_pending(tail_log):
                return
        elif op == "UPDATE_STATUS_UPDATED_NEED_REBOOT":
            agent.run("update_engine_client --reset_status >/dev/null 2>&1 || true")
        time.sleep(0.5)

    agent.run("restart update-engine >/dev/null 2>&1 || true")
    restart_deadline = time.time() + 20.0
    while time.time() < restart_deadline:
        _, last_status = agent.run("update_engine_client --status 2>&1 || true")
        if _parse_current_op(last_status) == "UPDATE_STATUS_IDLE":
            return
        time.sleep(0.5)
    raise RuntimeError(f"update_engine failed to reach UPDATE_STATUS_IDLE:\n{last_status}")


def _compact_ue_log(log_text: str) -> str:
    """Collapse multi-KB base64 XML signature attributes so assertion tails show actual log lines."""
    return re.sub(
        r'(Offutt(?:Freshness|Signature)(?:Ed25519|MlDsa87)|MetadataSignatureRsa)="[^"]{80,}"',
        lambda m: f'{m.group(1)}="<b64:{len(m.group(0)) - len(m.group(1)) - 3}>"',
        log_text,
    )


def _trigger_and_wait_result(agent: GuestSerialAgent, expect_success: bool, timeout: float = 300.0) -> tuple[str, str]:
    """Wait for IDLE, ensure offutt.ca hosts mapping, trigger non-blockingly, and poll until terminal state."""
    _ensure_guest_offutt_hosts(agent)
    _wait_update_engine_idle(agent)
    _ensure_guest_offutt_hosts(agent)
    _, log_len_str = agent.run("wc -c </var/log/update_engine.log 2>/dev/null || echo 0")
    log_offset = int(log_len_str.strip() or "0")
    trigger_cmd = (
        "rm -f /tmp/tios-ue-trigger.log; "
        "update_engine_client --check_for_update --update >/tmp/tios-ue-trigger.log 2>&1 </dev/null &"
    )
    _, trigger_out = agent.run(trigger_cmd)
    start_t = time.time()
    deadline = start_t + timeout
    saw_check = False
    retriggered = False
    last_status = ""
    while time.time() < deadline:
        _, st = agent.run("update_engine_client --status 2>&1 || true")
        last_status = st
        op = _parse_current_op(st)
        if op in ACTIVE_UPDATE_OPS:
            saw_check = True
        if op in LARGE_TRANSFER_OPS:
            time.sleep(1.5)
            continue
        if op == "UPDATE_STATUS_UPDATED_NEED_REBOOT":
            _, tail_log = agent.run(f"tail -c +{log_offset + 1} /var/log/update_engine.log 2>/dev/null || true")
            if not expect_success:
                raise AssertionError(
                    f"Expected update refusal, but update succeeded!\nStatus:\n{st}\nLog:\n{_compact_ue_log(tail_log)[-12000:]}"
                )
            return op, tail_log
        if op in ("", "UPDATE_STATUS_IDLE", "UPDATE_STATUS_REPORTING_ERROR_EVENT"):
            _, tail_log = agent.run(f"tail -c +{log_offset + 1} /var/log/update_engine.log 2>/dev/null || true")
            if "<updatecheck/>" in tail_log or "<updatecheck>" in tail_log or "UpdateCheckAllowed" in tail_log:
                saw_check = True
            check_finished = (
                "Processing Done." in tail_log
                or "Update failed." in tail_log
                or "ActionProcessor: finished" in tail_log
                or "No update." in tail_log
            )
            if saw_check and op == "UPDATE_STATUS_IDLE" and not _error_event_pending(tail_log) and check_finished:
                if expect_success:
                    diag = f"\nNetDiag:\n{_guest_net_diag(agent)}" if "HTTPResponseCode=0" in tail_log else ""
                    raise AssertionError(
                        f"Expected update success, but ended in {op}!\nTrigger:{trigger_out}\nStatus:\n{st}\nLog:\n{_compact_ue_log(tail_log)[-12000:]}{diag}"
                    )
                return op, tail_log
            if not saw_check and not retriggered and op == "UPDATE_STATUS_IDLE" and (time.time() - start_t) > 12.0:
                agent.run(trigger_cmd)
                retriggered = True
        time.sleep(1.5)
    _, tail_log = agent.run(f"tail -c +{log_offset + 1} /var/log/update_engine.log 2>/dev/null || true")
    raise TimeoutError(
        f"Timed out waiting for update_engine terminal state (last={last_status}):\n{_compact_ue_log(tail_log)[-12000:]}"
    )


def _raise_refusal_missing(agent: GuestSerialAgent, label: str, log_text: str) -> None:
    diag = f"\nNetDiag:\n{_guest_net_diag(agent)}" if "HTTPResponseCode=0" in log_text else ""
    raise AssertionError(f"{label} missing expected refusal log:\n{_compact_ue_log(log_text)[-12000:]}{diag}")


def run_ota_e2e_stage(
    *,
    cros_root: str,
    image_n: str,
    payload_n1: str,
    version_n: str,
    version_n1: str,
    version_n2: str,
    keys_dir: str,
    pki_dir: str,
    offutt_ctl: str,
    offutt_server: str,
    ovmf_code: str,
    ovmf_vars: str,
    workdir: str,
    out_dir: str,
    start_swtpm_fn,
    stop_swtpm_fn,
    connect_qmp_fn,
    shutdown_qemu_fn,
) -> dict[str, object]:
    proxy_mod = _load_proxy_mod()
    keys_p = Path(keys_dir)
    key_paths, decrypted_keys_dir = _prepare_offutt_keys(keys_p)
    pki_p = Path(pki_dir)
    work_p = Path(workdir) / "ota-e2e"
    work_p.mkdir(parents=True, exist_ok=True)
    storage_p = work_p / "payloads"
    storage_p.mkdir(parents=True, exist_ok=True)

    sign_ed_fn = lambda msg: sign_ed25519_openssl(key_paths["ed_key"], msg)

    server = OffuttLocalServer(offutt_server, keys_p, storage_p, work_p)
    proxy = proxy_mod.OtaTlsProxy(
        ("127.0.0.1", 0),
        ("127.0.0.1", server.port),
        pki_p / "leaf.pem",
        pki_p / "leaf.key",
        idle_timeout=180.0,
    ).start()

    disk_q = str(work_p / "ota_guest.qcow2")
    vars_q = str(work_p / "ota_vars.fd")
    qmp_s = str(work_p / "ota_qmp.sock")
    tty1_s = str(work_p / "ota_tty1.sock")
    ser_boot1 = str(Path(out_dir) / "serial-ota-boot1.log")
    ser_boot2 = str(Path(out_dir) / "serial-ota-boot2.log")
    qemu_err_log = str(Path(out_dir) / "qemu-ota-stderr.log")
    tpm_dir = tempfile.mkdtemp(prefix="tios-ota-swtpm-")
    tpm_s = f"{tpm_dir}/sock"

    results: dict[str, object] = {}
    tpm_proc = None
    proc = None
    qemu_err_fh = None
    sock = None
    agent = None
    try:
        subprocess.run(["qemu-img", "create", "-f", "qcow2", "-F", "raw", "-b", image_n, disk_q], check=True)
        shutil.copy2(ovmf_vars, vars_q)

        # Pre-build and verify every catalog before booting QEMU (compile ML-DSA-87 signer once)
        with MlDsa87CrosSdkSigner(cros_root, key_paths["mldsa_key"]) as mldsa_signer:
            sign_mldsa_fn = mldsa_signer.sign

            cat_downgrade = work_p / "cat_downgrade.json"
            _offutt_publish(offutt_ctl, key_paths, cat_downgrade, storage_p, Path(payload_n1), version_n, channel="stable", ttl_hours=24)
            _offutt_verify_catalog(offutt_ctl, key_paths, cat_downgrade)

            cat_expired = work_p / "cat_expired.json"
            exp_outer = json.loads(cat_downgrade.read_text(encoding="utf-8"))
            exp_inner = mutate_expired_catalog(json.loads(exp_outer["catalog_json"]))
            exp_signed = resign_catalog_envelope(exp_outer, exp_inner, sign_ed_fn, sign_mldsa_fn)
            cat_expired.write_text(json.dumps(exp_signed, indent=2) + "\n", encoding="utf-8")

            cat_relabel = work_p / "cat_relabel.json"
            _offutt_publish(offutt_ctl, key_paths, cat_relabel, storage_p, Path(payload_n1), version_n1, channel="beta", ttl_hours=24)
            rel_outer = json.loads(cat_relabel.read_text(encoding="utf-8"))
            rel_inner = mutate_relabelled_catalog(json.loads(rel_outer["catalog_json"]))
            rel_signed = resign_catalog_envelope(rel_outer, rel_inner, sign_ed_fn, sign_mldsa_fn)
            cat_relabel.write_text(json.dumps(rel_signed, indent=2) + "\n", encoding="utf-8")
            _offutt_verify_catalog(offutt_ctl, key_paths, cat_relabel)

            cat_valid_n1 = work_p / "cat_valid_n1.json"
            _offutt_publish(offutt_ctl, key_paths, cat_valid_n1, storage_p, Path(payload_n1), version_n1, channel="stable", ttl_hours=48)
            _bump_catalog_to_epoch(offutt_ctl, key_paths, cat_valid_n1, target_epoch=5, ttl_hours=48)
            _offutt_verify_catalog(offutt_ctl, key_paths, cat_valid_n1)

            # F6 SHA-512 mismatch catalog: keep real SHA-256 & payload bytes, sign a wrong 64-byte OffuttSha512 with ML-DSA-87!
            cat_bad_sha512 = work_p / "cat_bad_sha512.json"
            b512_outer = json.loads(cat_valid_n1.read_text(encoding="utf-8"))
            b512_inner = mutate_bad_sha512_catalog(
                json.loads(b512_outer["catalog_json"]),
                version_n1,
                sign_mldsa_fn,
                epoch=3,
            )
            b512_signed = resign_catalog_envelope(b512_outer, b512_inner, sign_ed_fn, sign_mldsa_fn)
            cat_bad_sha512.write_text(json.dumps(b512_signed, indent=2) + "\n", encoding="utf-8")
            _offutt_verify_catalog(offutt_ctl, key_paths, cat_bad_sha512)

            # Post-upgrade Epoch rollback catalog: valid N+2 signed at epoch 2 (< persisted epoch 5)!
            cat_epoch_rollback = work_p / "cat_epoch_rollback.json"
            _offutt_publish(offutt_ctl, key_paths, cat_epoch_rollback, storage_p, Path(payload_n1), version_n2, channel="stable", ttl_hours=48)
            _offutt_verify_catalog(offutt_ctl, key_paths, cat_epoch_rollback)

        server.start(cat_downgrade)
        tpm_proc = start_swtpm_fn(tpm_dir, tpm_s)
        proc, qemu_err_fh = _launch_ota_qemu(ovmf_code, vars_q, disk_q, qmp_s, ser_boot1, tty1_s, tpm_s, proxy.port, qemu_err_log)
        sock = connect_qmp_fn(qmp_s, proc=proc)
        agent = GuestSerialAgent(tty1_s, timeout=120.0)
        agent.wait_ready(timeout=120.0)

        # Wait for shill DHCP on eth0 + update_engine D-Bus readiness
        deadline_net = time.time() + 60.0
        while time.time() < deadline_net:
            rc_ip, ip_out = agent.run("ip -4 addr show scope global && update_engine_client --status")
            if rc_ip == 0 and "10.0.2." in ip_out and "CURRENT_OP=" in ip_out:
                break
            time.sleep(1.5)
        else:
            raise RuntimeError("Guest network or update_engine failed to become ready")
        agent.run("stop crosdns >/dev/null 2>&1 || true; umount /etc/hosts >/dev/null 2>&1 || umount -l /etc/hosts >/dev/null 2>&1 || true")
        _ensure_guest_offutt_hosts(agent)

        # Section 3 & 4.3 baseline checks
        _, nss_out = agent.run("grep -E '^hosts:' /etc/nsswitch.conf")
        files_pos = nss_out.find("files")
        dns_pos = nss_out.find("dns")
        if files_pos < 0 or dns_pos < 0 or files_pos >= dns_pos:
            raise AssertionError(f"/etc/nsswitch.conf must list files before dns: {nss_out}")
        _, slot_before = agent.run("rootdev -s")
        slot_before = slot_before.strip()
        _, ver_before = agent.run("sed -n 's/^CHROMEOS_RELEASE_VERSION=//p' /etc/lsb-release")
        ver_before = ver_before.strip()
        if ver_before != version_n:
            raise AssertionError(f"Expected guest N version {version_n}, got {ver_before}")
        results["slot_before"] = slot_before
        results["version_before"] = ver_before
        print(f"[OTA-E2E] Booted N: slot={slot_before} version={ver_before}", flush=True)

        # Negative 1: Downgrade (target == V_N replayed via signed XML as if by a compromised server)
        server.start(cat_downgrade)
        downgrade_xml = server.capture_update_xml(APP_ID, BOARD, "stable", "2000.01.01.0")
        if b'status="ok"' not in downgrade_xml or version_n.encode("ascii") not in downgrade_xml:
            raise AssertionError(
                f"Expected captured downgrade catalog response to offer {version_n} with status=\"ok\", "
                f"got:\n{downgrade_xml.decode('utf-8', errors='replace')[-2000:]}"
            )
        server.start_static_xml(downgrade_xml)
        _, log_down = _trigger_and_wait_result(agent, expect_success=False)
        if "not newer than the running version" not in log_down:
            _raise_refusal_missing(agent, "Downgrade negative check", log_down)
        results["neg_downgrade"] = "REFUSED_AS_EXPECTED"
        print("[OTA-E2E] Negative 1 (Downgrade V_N -> V_N): PASS (refused)", flush=True)

        # Negative 2: Expired freshness (authentically signed catalog with expires_at 2h in the past; server allows serving it so device VerifyOffuttFreshness refuses it)
        server.start(cat_expired, enforce_expiry=False)
        _, log_exp = _trigger_and_wait_result(agent, expect_success=False)
        if "Offutt freshness statement expired" not in log_exp:
            _raise_refusal_missing(agent, "Expired-freshness negative check", log_exp)
        results["neg_expired_freshness"] = "REFUSED_AS_EXPECTED"
        print("[OTA-E2E] Negative 2 (Expired freshness): PASS (refused)", flush=True)

        # Negative 3: Relabelled payload (beta -> stable)
        server.start(cat_relabel)
        _, log_rel = _trigger_and_wait_result(agent, expect_success=False)
        if "signature verification failed" not in log_rel and "PQC verification failed" not in log_rel:
            _raise_refusal_missing(agent, "Relabelled-payload negative check", log_rel)
        results["neg_relabelled_payload"] = "REFUSED_AS_EXPECTED"
        print("[OTA-E2E] Negative 3 (Relabelled v2 payload): PASS (refused)", flush=True)

        # Negative 4: Gap-list F6 SHA-512 mismatch (SHA-256 valid, signed OffuttSha512 mismatched!)
        server.start(cat_bad_sha512)
        _, log_sha512 = _trigger_and_wait_result(agent, expect_success=False, timeout=420.0)
        if "offutt_sha512_calculator_.raw_hash() == payload_->offutt_sha512" not in log_sha512 and "kPayloadHashMismatchError" not in log_sha512:
            _raise_refusal_missing(agent, "F6 SHA-512 mismatch check", log_sha512)
        _, slot_mid = agent.run("rootdev -s")
        if slot_mid.strip() != slot_before:
            raise AssertionError(f"Active slot changed after SHA-512 mismatch: {slot_mid}")
        results["neg_sha512_mismatch"] = "REFUSED_AS_EXPECTED"
        print("[OTA-E2E] Negative 4 (F6 SHA-512 mismatch with valid SHA-256): PASS (refused in DeltaPerformer::VerifyPayload)", flush=True)

        # Positive N -> N+1 Upgrade (epoch = 5)
        server.start(cat_valid_n1)
        op_ok, log_up = _trigger_and_wait_result(agent, expect_success=True, timeout=420.0)
        if "Payload SHA-512 matches the Offutt-signed digest." not in log_up:
            raise AssertionError(f"Positive N->N+1 log missing F6 SHA-512 confirmation:\n{_compact_ue_log(log_up)[-12000:]}")
        print(f"[OTA-E2E] N -> N+1 downloaded, verified (Ed25519+ML-DSA-87+RSA-4096+SHA-256+SHA-512), status={op_ok}; rebooting...", flush=True)

        # Flush GPT slot B priority and persisted prefs before ACPI shutdown.
        agent.run("sync")

        # Clean reboot across swtpm reset into slot B (V_{N+1})
        agent.close()
        agent = None
        shutdown_qemu_fn(proc, sock)
        sock = None
        if qemu_err_fh is not None:
            qemu_err_fh.close()
            qemu_err_fh = None
        stop_swtpm_fn(tpm_proc)
        tpm_proc = start_swtpm_fn(tpm_dir, tpm_s)
        proc, qemu_err_fh = _launch_ota_qemu(ovmf_code, vars_q, disk_q, qmp_s, ser_boot2, tty1_s, tpm_s, proxy.port, qemu_err_log)
        sock = connect_qmp_fn(qmp_s, proc=proc)
        agent = GuestSerialAgent(tty1_s, timeout=120.0)
        agent.wait_ready(timeout=120.0)

        deadline_net2 = time.time() + 60.0
        while time.time() < deadline_net2:
            rc_ip2, ip_out2 = agent.run("ip -4 addr show scope global && update_engine_client --status")
            if rc_ip2 == 0 and "10.0.2." in ip_out2 and "CURRENT_OP=" in ip_out2:
                break
            time.sleep(1.5)
        else:
            raise RuntimeError("Guest network or update_engine failed to become ready after boot 2")
        agent.run("stop crosdns >/dev/null 2>&1 || true; umount /etc/hosts >/dev/null 2>&1 || umount -l /etc/hosts >/dev/null 2>&1 || true")
        _ensure_guest_offutt_hosts(agent)

        _, slot_after = agent.run("rootdev -s")
        slot_after = slot_after.strip()
        _, ver_after = agent.run("sed -n 's/^CHROMEOS_RELEASE_VERSION=//p' /etc/lsb-release")
        ver_after = ver_after.strip()
        _, max_ep = agent.run("cat /var/lib/update_engine/prefs/offutt-max-catalog-epoch")
        max_ep = max_ep.strip()
        _, dm_st = agent.run("dmsetup status vroot 2>/dev/null || rootdev")

        if slot_after == slot_before:
            raise AssertionError(f"Slot failed to switch across OTA reboot (stayed on {slot_after})")
        if ver_after != version_n1:
            raise AssertionError(f"Expected post-reboot version {version_n1}, got {ver_after}")
        if max_ep != "5":
            raise AssertionError(f"Expected offutt-max-catalog-epoch == '5' after reboot, got {max_ep!r}")
        if " V" not in dm_st or " C" in dm_st:
            raise AssertionError(f"Expected dm-verity vroot status to be verified (' V', not ' C'), got {dm_st.strip()!r}")
        results["slot_after"] = slot_after
        results["version_after"] = ver_after
        results["persisted_max_epoch"] = max_ep
        results["dm_verity_post_reboot"] = dm_st.strip()
        print(f"[OTA-E2E] Rebooted into N+1: slot={slot_before}->{slot_after}, version={ver_after}, max_epoch={max_ep}!", flush=True)

        # Negative 5: Epoch rollback (valid N+2 catalog signed at epoch 2 < persisted epoch 5)
        server.start(cat_epoch_rollback)
        _, log_rb = _trigger_and_wait_result(agent, expect_success=False)
        if "older than the highest seen epoch 5" not in log_rb:
            _raise_refusal_missing(agent, "Epoch-rollback negative check", log_rb)
        results["neg_epoch_rollback"] = "REFUSED_AS_EXPECTED"
        print("[OTA-E2E] Negative 5 (Epoch rollback 2 < 5): PASS (refused)", flush=True)

        results["status"] = "OTA_E2E_ALL_GATES_PASS"
        (Path(out_dir) / "ota-e2e-report.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print("OTA_E2E_ALL_GATES_PASS", flush=True)
        return results
    finally:
        if agent is not None:
            agent.close()
        if proc is not None and sock is not None:
            shutdown_qemu_fn(proc, sock)
        elif proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        if qemu_err_fh is not None:
            try:
                qemu_err_fh.close()
            except OSError:
                pass
        stop_swtpm_fn(tpm_proc)
        shutil.rmtree(tpm_dir, ignore_errors=True)
        proxy.stop()
        server.stop()
        srv_log = work_p / "offutt-server.log"
        if srv_log.is_file():
            try:
                shutil.copy2(srv_log, Path(out_dir) / "offutt-server.log")
            except OSError:
                pass
        if decrypted_keys_dir is not None:
            for p in decrypted_keys_dir.iterdir():
                if p.is_file():
                    _shred_and_unlink(p)
            shutil.rmtree(decrypted_keys_dir, ignore_errors=True)
