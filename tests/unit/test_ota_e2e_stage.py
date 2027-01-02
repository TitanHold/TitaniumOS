#!/usr/bin/env python3
"""Unit tests for scripts/gcp/ota_e2e_stage.py (Offutt CLI flags, catalog mutations, v2/freshness signing)."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE_PY = REPO_ROOT / "scripts/gcp/ota_e2e_stage.py"
VERIFY_KVM_PY = REPO_ROOT / "scripts/gcp/verify-kvm.py"
STRICT = os.environ.get("TITANIUMOS_TEST_STRICT") == "1"


def _load_stage():
    spec = importlib.util.spec_from_file_location("ota_e2e_stage", str(STAGE_PY))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample_catalog(version: str = "2026.12.14.1") -> dict:
    sha256 = hashlib.sha256(b"payload").digest()
    sha512 = hashlib.sha512(b"payload").digest()
    artifact = {
        "filename": f"titaniumos-{version}-full.bin",
        "size": 4096,
        "sha256_b64": base64.b64encode(sha256).decode("ascii"),
        "sha256_hex": sha256.hex(),
        "sha512_b64": base64.b64encode(sha512).decode("ascii"),
        "sha512_hex": sha512.hex(),
        "metadata_size": 128,
        "metadata_signature_rsa": "RSA_SIG",
        "payload_signature_ed25519": "ED_SIG",
        "payload_signature_ml_dsa_87": "OLD_PQC_SIG",
        "is_delta": False,
        "source_version": None,
    }
    release = {
        "version": version,
        "published_at": "2026-12-14T00:00:00Z",
        "rollout_percentage": 100,
        "max_days_to_scatter": 7,
        "deadline": None,
        "full_payload": artifact,
        "delta_payloads": {},
        "release_notes_url": None,
    }
    return {
        "schema_version": 3,
        "epoch": 5,
        "generated_at": "2026-12-14T00:00:00Z",
        "expires_at": "2026-12-16T00:00:00Z",
        "app_id": "{717A4105-A3D6-46E2-9E41-717A41050001}",
        "board": "amd64-titanium",
        "rsa_public_key_pem": "PEM",
        "channels": {
            "stable": {"name": "stable", "latest_version": version, "min_allowed_version": None, "releases": {version: release}},
            "beta": {"name": "beta", "latest_version": version, "min_allowed_version": None, "releases": {version: release}},
            "alpha": {"name": "alpha", "latest_version": None, "min_allowed_version": None, "releases": {}},
            "canary": {"name": "canary", "latest_version": None, "min_allowed_version": None, "releases": {}},
        },
    }


class OtaE2eStageTests(unittest.TestCase):
    def test_build_offutt_v2_pqc_message_layout_and_normalization(self) -> None:
        mod = _load_stage()
        sha256 = hashlib.sha256(b"payload").digest()
        sha512 = hashlib.sha512(b"payload").digest()
        msg = mod.build_offutt_v2_pqc_message(
            sha256,
            sha512,
            123456,
            "{717a4105-a3d6-46e2-9e41-717a41050001}",
            "AMD64-TITANIUM",
            "STABLE",
            "2026.12.14.1",
            "",
        )
        prefix = b"offutt-payload-pqc-v2:"
        self.assertTrue(msg.startswith(prefix))
        off = len(prefix)
        self.assertEqual(msg[off : off + 32], sha256)
        off += 32
        self.assertEqual(msg[off : off + 64], sha512)
        off += 64
        self.assertEqual(struct.unpack("<Q", msg[off : off + 8])[0], 123456)
        off += 8

        expected_fields = [
            b"{717A4105-A3D6-46E2-9E41-717A41050001}",
            b"amd64-titanium",
            b"stable",
            b"2026.12.14.1",
            b"",
        ]
        for exp in expected_fields:
            flen = struct.unpack("<H", msg[off : off + 2])[0]
            off += 2
            self.assertEqual(msg[off : off + flen], exp)
            off += flen
        self.assertEqual(off, len(msg))

    def test_build_offutt_freshness_message_matches_offutt_core(self) -> None:
        mod = _load_stage()
        exp_unix = mod.parse_rfc3339_unix("2026-12-16T00:00:00Z")
        msg = mod.build_offutt_freshness_message(
            "{717a4105-a3d6-46e2-9e41-717a41050001}",
            "AMD64-TITANIUM",
            5,
            exp_unix,
        )
        prefix = b"offutt-freshness-v1:"
        self.assertTrue(msg.startswith(prefix))
        off = len(prefix)
        for exp in (b"{717A4105-A3D6-46E2-9E41-717A41050001}", b"amd64-titanium"):
            flen = struct.unpack("<H", msg[off : off + 2])[0]
            off += 2
            self.assertEqual(msg[off : off + flen], exp)
            off += flen
        epoch, expires = struct.unpack("<Qq", msg[off : off + 16])
        self.assertEqual(epoch, 5)
        self.assertEqual(expires, exp_unix)
        self.assertEqual(off + 16, len(msg))

    def test_offutt_ctl_cli_flags_match_offutt_ctl_schema(self) -> None:
        mod = _load_stage()
        kp = {
            "rsa_key": Path("/k/update-payload-key.pem"),
            "rsa_pub": Path("/k/update-payload-key.pub.pem"),
            "ed_key": Path("/k/offutt-ed25519.key"),
            "ed_pub": Path("/k/offutt-ed25519.pub"),
            "mldsa_key": Path("/k/offutt-mldsa87.key"),
            "mldsa_pub": Path("/k/offutt-mldsa87.pub"),
        }
        init_cmd = mod.build_init_catalog_cmd("offutt-ctl", kp, Path("/tmp/cat.json"), ttl_hours=24)
        self.assertIn("--mldsa87-pubkey", init_cmd)
        self.assertIn("--rsa-pubkey", init_cmd)

        pub_cmd = mod.build_publish_cmd(
            "offutt-ctl", kp, Path("/tmp/cat.json"), Path("/tmp/p"), Path("/tmp/a.bin"), "2026.12.14.1"
        )
        self.assertIn("--file", pub_cmd)
        self.assertNotIn("--payload", pub_cmd)
        self.assertIn("--mldsa87-pubkey", pub_cmd)

        ref_cmd = mod.build_refresh_cmd("offutt-ctl", kp, Path("/tmp/cat.json"))
        self.assertIn("--mldsa87-pubkey", ref_cmd)

    def test_catalog_mutations_and_resign_envelope(self) -> None:
        mod = _load_stage()
        cat = _sample_catalog("2026.12.14.1")
        cat["channels"]["stable"]["latest_version"] = None
        cat["channels"]["stable"]["releases"] = {}

        rel = mod.mutate_relabelled_catalog(cat)
        self.assertEqual(rel["channels"]["stable"]["name"], "stable")
        self.assertNotIn("channel", rel["channels"]["stable"])
        self.assertIn("2026.12.14.1", rel["channels"]["stable"]["releases"])
        self.assertEqual(rel["channels"]["beta"]["releases"], {})

        seen_calls: list[tuple[bytes, bytes]] = []

        def fake_mldsa(msg: bytes, ctx: bytes) -> str:
            seen_calls.append((msg, ctx))
            return "PQC_SIG_" + ctx.decode("ascii")

        def fake_ed(msg: bytes) -> str:
            return "ED_SIG_" + str(len(msg))

        b512 = mod.mutate_bad_sha512_catalog(rel, "2026.12.14.1", fake_mldsa, epoch=3)
        self.assertEqual(b512["epoch"], 3)
        art = b512["channels"]["stable"]["releases"]["2026.12.14.1"]["full_payload"]
        self.assertEqual(art["payload_signature_ml_dsa_87"], "PQC_SIG_offutt-payload-pqc-v2")
        self.assertNotIn("signature_ml_dsa_87", art)
        self.assertNotEqual(art["sha512_hex"], rel["channels"]["stable"]["releases"]["2026.12.14.1"]["full_payload"]["sha512_hex"])

        env = {"key_id": "ed1", "pqc_key_id": "pqc1"}
        signed = mod.resign_catalog_envelope(env, b512, fake_ed, fake_mldsa)
        self.assertEqual(signed["key_id"], "ed1")
        self.assertEqual(signed["pqc_key_id"], "pqc1")
        self.assertEqual(signed["signature_ml_dsa_87"], "PQC_SIG_offutt-catalog-v2")
        self.assertEqual(signed["freshness_signature_ml_dsa_87"], "PQC_SIG_offutt-freshness-v1")
        self.assertEqual(json.loads(signed["catalog_json"])["epoch"], 3)

    @unittest.skipUnless(STRICT or shutil.which("openssl"), "requires the openssl CLI")
    def test_sign_ed25519_openssl_roundtrip(self) -> None:
        mod = _load_stage()
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            sk = td_p / "ed.key"
            pk = td_p / "ed.pub"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(sk)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(sk), "-pubout", "-out", str(pk)], check=True, capture_output=True)
            msg = b"offutt-freshness-v1:test-payload"
            sig_b64 = mod.sign_ed25519_openssl(sk, msg)
            sig_bytes = base64.b64decode(sig_b64)
            self.assertEqual(len(sig_bytes), 64)
            msg_f = td_p / "m.bin"
            sig_f = td_p / "s.bin"
            msg_f.write_bytes(msg)
            sig_f.write_bytes(sig_bytes)
            res = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pk), "-rawin", "-in", str(msg_f), "-sigfile", str(sig_f)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

            # Also verify 83-byte PKCS#8 v2 PEM (as written by ed25519-dalek / offutt-ctl keygen)
            v1_lines = [ln.strip() for ln in sk.read_text(encoding="utf-8").splitlines() if not ln.startswith("-----")]
            v1_der = base64.b64decode("".join(v1_lines))
            pub_lines = [ln.strip() for ln in pk.read_text(encoding="utf-8").splitlines() if not ln.startswith("-----")]
            pub_der = base64.b64decode("".join(pub_lines))
            v2_der = bytes.fromhex("3051020101300506032b657004220420") + v1_der[16:48] + bytes.fromhex("812100") + pub_der[-32:]
            sk_v2 = td_p / "ed_v2.key"
            sk_v2.write_text(f"-----BEGIN PRIVATE KEY-----\n{base64.b64encode(v2_der).decode('ascii')}\n-----END PRIVATE KEY-----\n", encoding="utf-8")
            sig_v2_f = td_p / "s_v2.bin"
            sig_v2_f.write_bytes(base64.b64decode(mod.sign_ed25519_openssl(sk_v2, msg)))
            res_v2 = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pk), "-rawin", "-in", str(msg_f), "-sigfile", str(sig_v2_f)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_v2.returncode, 0, res_v2.stderr)

    def test_verify_kvm_ota_e2e_rejects_non_dev_profile(self) -> None:
        src = VERIFY_KVM_PY.read_text(encoding="utf-8")
        self.assertIn('if args.profile != "dev-autologin":', src)
        self.assertIn("SECURITY ERROR: --ota-e2e is restricted to --profile dev-autologin.", src)

    def test_qemu_launch_avoids_unread_stderr_pipe_and_caches_mldsa_signer(self) -> None:
        src = STAGE_PY.read_text(encoding="utf-8")
        self.assertNotIn("stderr=subprocess.PIPE", src)
        self.assertIn("with MlDsa87CrosSdkSigner(", src)
        self.assertIn("files_pos = nss_out.find(", src)
        self.assertIn('tpm_dir = tempfile.mkdtemp(prefix="tios-ota-swtpm-")', src)
        self.assertNotIn('work_p / "swtpm"', src)

    def test_static_xml_replay_server_and_signed_expired_catalog(self) -> None:
        mod = _load_stage()
        sample_xml = b'<?xml version="1.0"?><response protocol="3.0"><app status="ok"/></response>'
        with tempfile.TemporaryDirectory() as td:
            srv = mod.OffuttLocalServer("/bin/false", Path("/nonexistent"), Path("/nonexistent"), Path(td))
            srv.start_static_xml(sample_xml)
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{srv.port}/service/update2",
                    data=b"<request/>",
                    headers={"Content-Type": "application/xml"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers.get("Content-Type"), "application/xml; charset=utf-8")
                    self.assertEqual(resp.read(), sample_xml)
            finally:
                srv.stop()

        now = dt.datetime(2026, 12, 15, 6, 0, 0, tzinfo=dt.timezone.utc)
        exp = mod.mutate_expired_catalog(_sample_catalog("2026.12.15.1"), now_utc=now)
        gen_ts = mod.parse_rfc3339_unix(exp["generated_at"])
        exp_ts = mod.parse_rfc3339_unix(exp["expires_at"])
        self.assertLess(gen_ts, exp_ts)
        self.assertLess(exp_ts, int(now.timestamp()))

        src = STAGE_PY.read_text(encoding="utf-8")
        self.assertIn("server.start_static_xml(downgrade_xml)", src)
        self.assertIn("server.start(cat_expired, enforce_expiry=False)", src)
        self.assertNotIn("date -s", src)

    def test_wait_update_engine_idle_restart_and_sync_before_reboot(self) -> None:
        mod = _load_stage()
        self.assertTrue(mod._error_event_pending("Reporting the error event\n"))
        self.assertFalse(mod._error_event_pending("Reporting the error event\nError event sent.\n"))
        self.assertFalse(mod._error_event_pending("UPDATE_STATUS_IDLE\n"))

        orig_sleep = mod.time.sleep

        def _noop_sleep(_s):
            return None

        mod.time.sleep = _noop_sleep
        try:
            cmds: list[str] = []
            statuses = iter([
                "CURRENT_OP=UPDATE_STATUS_REPORTING_ERROR_EVENT\n",
                "CURRENT_OP=UPDATE_STATUS_IDLE\n",
                "CURRENT_OP=UPDATE_STATUS_IDLE\n",
            ])
            tails = iter([
                "Reporting the error event\n",
                "Reporting the error event\nError event sent.\n",
            ])

            class _FakeAgent:
                def run(self, cmd: str, timeout: float = 180.0) -> tuple[int, str]:
                    cmds.append(cmd)
                    if "--status" in cmd:
                        return 0, next(statuses)
                    if "tail -n" in cmd:
                        return 0, next(tails)
                    return 0, ""

            mod._wait_update_engine_idle(_FakeAgent(), timeout=5.0)
            self.assertEqual(len(cmds), 5)

            stuck_cmds: list[str] = []
            restarted = False

            class _StuckAgent:
                def run(self, cmd: str, timeout: float = 180.0) -> tuple[int, str]:
                    nonlocal restarted
                    stuck_cmds.append(cmd)
                    if "restart update-engine" in cmd:
                        restarted = True
                        return 0, ""
                    if "--status" in cmd:
                        return 0, "CURRENT_OP=UPDATE_STATUS_IDLE\n" if restarted else "CURRENT_OP=UPDATE_STATUS_REPORTING_ERROR_EVENT\n"
                    return 0, ""

            mod._wait_update_engine_idle(_StuckAgent(), timeout=0.0)
            self.assertTrue(any("restart update-engine" in c for c in stuck_cmds))
        finally:
            mod.time.sleep = orig_sleep

        src = STAGE_PY.read_text(encoding="utf-8")
        wait_idx = src.index("_wait_update_engine_idle(agent)")
        wc_idx = src.index('wc -c </var/log/update_engine.log')
        self.assertLess(wait_idx, wc_idx)
        self.assertIn('agent.run("sync")', src)

    def test_ensure_guest_offutt_hosts_clears_crosdns_overlay(self) -> None:
        mod = _load_stage()

        class _OkAgent:
            def run(self, _cmd: str, timeout: float = 180.0) -> tuple[int, str]:
                return 0, "10.0.2.100      offutt.ca\n"

        mod._ensure_guest_offutt_hosts(_OkAgent())

        class _BadAgent:
            def run(self, cmd: str, timeout: float = 180.0) -> tuple[int, str]:
                if "grep -E '^10" in cmd:
                    return 1, ""
                return 0, "127.0.0.1 localhost\n"

        with self.assertRaises(RuntimeError) as ctx:
            mod._ensure_guest_offutt_hosts(_BadAgent())
        self.assertIn("failed to resolve offutt.ca", str(ctx.exception))

        src = STAGE_PY.read_text(encoding="utf-8")
        self.assertIn("_ensure_guest_offutt_hosts(agent)", src)
        self.assertNotIn("getent", src)

    def test_guestfwd_uses_per_connection_cmd_pipe(self) -> None:
        mod = _load_stage()
        netdev = mod._build_guestfwd_netdev(44443)
        self.assertIn("user,id=n0,restrict=on,guestfwd=tcp:10.0.2.100:443-cmd:", netdev)
        self.assertIn("ota_tls_proxy.py pipe --upstream 127.0.0.1:44443", netdev)
        self.assertNotIn("-tcp:127.0.0.1:", netdev)

        src = STAGE_PY.read_text(encoding="utf-8")
        self.assertIn("_build_guestfwd_netdev(tls_port)", src)
        self.assertNotIn("-tcp:127.0.0.1:", src)

    def test_compact_ue_log_collapses_large_pqc_signatures(self) -> None:
        mod = _load_stage()
        big_sig = "A" * 6000
        raw = f'ERROR line\n<response><app><updatecheck status="noupdate" OffuttFreshnessMlDsa87="{big_sig}"/></app></response>\nProcessing Done.\n'
        compacted = mod._compact_ue_log(raw)
        self.assertIn('OffuttFreshnessMlDsa87="<b64:6000>"', compacted)
        self.assertIn("ERROR line", compacted)
        self.assertIn("Processing Done.", compacted)
        self.assertLess(len(compacted), 250)


if __name__ == "__main__":
    unittest.main()
