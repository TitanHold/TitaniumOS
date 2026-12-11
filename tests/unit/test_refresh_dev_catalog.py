"""Tests for scripts/gcp/refresh-dev-catalog.sh using a stub offutt-ctl (no real signing or serving)."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts/gcp/refresh-dev-catalog.sh"
STRICT = os.environ.get("TITANIUMOS_TEST_STRICT") == "1"


def _have_host_bash() -> bool:
    if not shutil.which("bash"):
        return False
    return subprocess.run(["bash", "-c", 'test -f "$1"', "_", __file__], capture_output=True).returncode == 0

STUB = r"""#!/usr/bin/env bash
set -euo pipefail
cmd="$1"; shift
printf '%s' "$cmd" >> "$STUB_LOG"
for a in "$@"; do printf ' %s' "$a" >> "$STUB_LOG"; done
printf '\n' >> "$STUB_LOG"
catalog=""; ed=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --catalog) catalog="$2"; shift 2 ;;
    --ed25519-key) ed="$2"; shift 2 ;;
    *) shift ;;
  esac
done
case "$cmd" in
  refresh-catalog)
    [[ -r "$ed" ]] || { echo "stub: ed25519 key unreadable: $ed" >&2; exit 3; }
    head -n 1 "$ed" >> "$STUB_LOG"
    [[ "${STUB_REFRESH_RC:-0}" == 0 ]] || exit "${STUB_REFRESH_RC}"
    echo '{"refreshed":true}' > "$catalog" ;;
  verify-catalog)
    exit "${STUB_VERIFY_RC:-0}" ;;
esac
"""


@unittest.skipUnless(STRICT or _have_host_bash(), "requires host-path bash")
class RefreshDevCatalogTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.keys = self.tmp / "keys"
        off = self.keys / "offutt"
        off.mkdir(parents=True)
        for name in ("offutt-ed25519.pub", "offutt-mldsa87.key", "offutt-mldsa87.pub"):
            (off / name).write_text(f"{name}\n", encoding="utf-8")
        (off / "offutt-ed25519.key").write_text("-----BEGIN PRIVATE KEY-----\nplain\n", encoding="utf-8")
        self.catalog = self.tmp / "catalog.json"
        self.catalog.write_text('{"epoch":2}', encoding="utf-8")
        self.stub = self.tmp / "offutt-ctl"
        self.stub.write_text(STUB, encoding="utf-8")
        self.stub.chmod(self.stub.stat().st_mode | stat.S_IXUSR)
        self.log = self.tmp / "stub.log"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_script(self, *extra: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ, STUB_LOG=str(self.log))
        env.pop("TITANIUMOS_KEY_PASSPHRASE_FD", None)
        env.pop("TITANIUMOS_KEY_PASSPHRASE_FILE", None)
        env.update(env_extra or {})
        args = ["bash", str(SCRIPT), "--catalog", str(self.catalog), "--keys-dir", str(self.keys),
                "--offutt-ctl", str(self.stub), *extra]
        return subprocess.run(args, capture_output=True, text=True, env=env)

    def backups(self) -> list[Path]:
        return sorted(self.tmp.glob("catalog.json.bak-*"))

    def test_refresh_then_verify_with_backup(self) -> None:
        res = self.run_script("--ttl-hours", "200")
        self.assertEqual(res.returncode, 0, res.stderr)
        calls = [line for line in self.log.read_text().splitlines() if line.startswith(("refresh", "verify"))]
        self.assertEqual([c.split()[0] for c in calls], ["refresh-catalog", "verify-catalog"])
        self.assertIn("--ttl-hours 200", calls[0])
        self.assertIn(f"--pubkey {self.keys}/offutt/offutt-ed25519.pub", calls[1])
        self.assertEqual(len(self.backups()), 1)
        self.assertEqual(self.backups()[0].read_text(), '{"epoch":2}')
        self.assertEqual(self.catalog.read_text().strip(), '{"refreshed":true}')

    def test_failed_verification_restores_the_backup(self) -> None:
        res = self.run_script(env_extra={"STUB_VERIFY_RC": "1"})
        self.assertEqual(res.returncode, 1)
        self.assertIn("restoring", res.stderr)
        self.assertEqual(self.catalog.read_text(), '{"epoch":2}')

    def test_failed_refresh_leaves_the_catalog_and_a_backup(self) -> None:
        res = self.run_script(env_extra={"STUB_REFRESH_RC": "4"})
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.catalog.read_text(), '{"epoch":2}')
        self.assertEqual(len(self.backups()), 1)

    def test_rejects_bad_ttl_and_missing_inputs(self) -> None:
        for ttl in ("0", "-5", "abc", "1.5"):
            self.assertEqual(self.run_script("--ttl-hours", ttl).returncode, 2, ttl)
        (self.keys / "offutt/offutt-mldsa87.pub").unlink()
        res = self.run_script()
        self.assertEqual(res.returncode, 1)
        self.assertIn("offutt-mldsa87.pub", res.stderr)
        self.assertFalse(self.backups())

    def test_encrypted_key_requires_a_passphrase(self) -> None:
        (self.keys / "offutt/offutt-ed25519.key").write_text("-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n", encoding="utf-8")
        res = self.run_script()
        self.assertEqual(res.returncode, 1)
        self.assertIn("is encrypted", res.stderr)
        self.assertFalse(self.log.exists())

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    def test_encrypted_key_is_decrypted_to_a_temp_file_and_removed(self) -> None:
        key = self.keys / "offutt/offutt-ed25519.key"
        plain = self.tmp / "plain.key"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(plain)], check=True, capture_output=True)
        pw = self.tmp / "pw"
        pw.write_text("correct horse\n", encoding="utf-8")
        subprocess.run(["openssl", "pkcs8", "-topk8", "-in", str(plain), "-out", str(key), "-v2", "aes-256-cbc",
                        "-passout", f"file:{pw}"], check=True, capture_output=True)
        res = self.run_script(env_extra={"TITANIUMOS_KEY_PASSPHRASE_FILE": str(pw)})
        self.assertEqual(res.returncode, 0, res.stderr)
        log = self.log.read_text()
        self.assertIn("-----BEGIN PRIVATE KEY-----", log)  # stub received the decrypted key
        used = next(line for line in log.splitlines() if line.startswith("refresh-catalog")).split("--ed25519-key ")[1].split()[0]
        self.assertNotEqual(used, str(key))
        self.assertFalse(Path(used).exists(), "decrypted key must be removed on exit")

        pw.write_text("wrong\n", encoding="utf-8")
        res = self.run_script(env_extra={"TITANIUMOS_KEY_PASSPHRASE_FILE": str(pw)})
        self.assertEqual(res.returncode, 1)
        self.assertIn("could not decrypt", res.stderr)


if __name__ == "__main__":
    unittest.main()
