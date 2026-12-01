"""Suite adversariale BREAK-05 — Porte fail-closed d'intégrité réseau (audit_integrity_gate.py + /audit/integrity)."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple

from audit_integrity_gate import evaluate_network_integrity
import seal_aims_manifest
from supela_p256 import generate_p256_keypair
from supela_pki import P256Certificate, issue_certificate, sign_governance_approval
from supela_sidecar import SupelaSidecarServer

BASE_DIR = Path(__file__).resolve().parent
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_get_json(url: str) -> Tuple[int, Dict[str, Any]]:
    req = urllib.request.Request(url, method="GET")
    try:
        with _DIRECT_OPENER.open(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        with err:
            return err.code, json.loads(err.read().decode("utf-8"))


def _copy_repo_to_temp(dst: Path) -> None:
    shutil.copytree(
        BASE_DIR,
        dst,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("__pycache__", ".git", "*.pyc", "*.sqlite3*"),
    )


def _reseal_temp_dir(repo_dir: Path) -> None:
    manifest_path = repo_dir / "MANIFEST_AIMS.sha256.json"
    files = {}
    for path in sorted(repo_dir.rglob("*")):
        if (
            not path.is_file()
            or any(part in seal_aims_manifest.EXCLUDED_DIRS for part in path.parts)
            or path == manifest_path
            or path.name in seal_aims_manifest.EXCLUDED_FILENAMES
        ):
            continue
        if path.suffix.lower() not in seal_aims_manifest.INCLUDED_SUFFIXES:
            continue
        files[path.relative_to(repo_dir).as_posix()] = seal_aims_manifest._sha256_file(path)  # noqa: SLF001
    manifest = {
        "manifest_id": "SUPELA-AIMS-TEMP-TEST",
        "version": "test",
        "status": "TEST_FIXTURE",
        "file_count": len(files),
        "files": files,
        "bundle_sha256": seal_aims_manifest._bundle_digest(files),  # noqa: SLF001
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


class TestBreak05NetworkIntegrityGate(unittest.TestCase):
    """5 tests adversariaux BREAK-05 vérifiant la porte d'intégrité réseau."""

    def test_break_05_1_current_repo_blocks_production_fail_closed(self) -> None:
        pub_path = BASE_DIR.parent / "supela_human_keys" / "human_pki_public_chain.json"
        pub_chain = None
        if pub_path.is_file():
            pub_data = json.loads(pub_path.read_text(encoding="utf-8"))
            pub_chain = [P256Certificate.from_dict(c) for c in pub_data["cert_chain"]]

        report = evaluate_network_integrity(BASE_DIR, human_public_chain=pub_chain)
        self.assertTrue(report["manifest_ok"])
        self.assertTrue(report["register_ok"])
        self.assertFalse(report["compliant_forbidden_found"])
        if pub_chain is not None:
            self.assertTrue(report["human_approval_verified"])
            self.assertEqual(report["human_approval_reason"], "VERIFIED")
        self.assertFalse(report["production_authorized"])
        self.assertEqual(report["verdict"], "BLOCKED_AWAITING_HUMAN_GATES")
        self.assertEqual(report["open_clauses"], ["AUD-7.2", "AUD-9.2"])

    def test_break_05_2_manifest_tampering_blocks_network_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_repo = Path(tmpdir) / "repo"
            _copy_repo_to_temp(tmp_repo)
            scope = tmp_repo / "AIMS_SCOPE.md"
            scope.write_text(scope.read_text(encoding="utf-8") + "\n<!-- tamper -->\n", encoding="utf-8")

            report = evaluate_network_integrity(tmp_repo)
            self.assertFalse(report["manifest_ok"])
            self.assertFalse(report["production_authorized"])
            self.assertEqual(report["verdict"], "BLOCKED_MANIFEST_TAMPER")

    def test_break_05_3_ai_signed_governance_approval_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_repo = Path(tmpdir) / "repo"
            _copy_repo_to_temp(tmp_repo)

            now_ts = time.time()
            root_kp = generate_p256_keypair()
            runtime_kp = generate_p256_keypair()
            ai_kp = generate_p256_keypair()
            root_cert = issue_certificate(
                issuer_keypair=root_kp,
                issuer_cert_id="ROOT-1",
                cert_id="ROOT-1",
                tier="ROOT",
                subject_id="root",
                subject_role="root_ca",
                subject_keypair=root_kp,
                not_before_ts=now_ts - 60,
                not_after_ts=now_ts + 3600,
                allowed_scopes=("ca:issue",),
            )
            rt_cert = issue_certificate(
                issuer_keypair=root_kp,
                issuer_cert_id="ROOT-1",
                cert_id="RT-1",
                tier="RUNTIME",
                subject_id="rt",
                subject_role="runtime_ca",
                subject_keypair=runtime_kp,
                not_before_ts=now_ts - 60,
                not_after_ts=now_ts + 3600,
                allowed_scopes=("ca:issue", "human:ratify"),
            )
            ai_cert = issue_certificate(
                issuer_keypair=runtime_kp,
                issuer_cert_id="RT-1",
                cert_id="AI-LEAF",
                tier="EPHEMERAL",
                subject_id="ai.worker",
                subject_role="ai_system_agent",
                subject_keypair=ai_kp,
                not_before_ts=now_ts - 60,
                not_after_ts=now_ts + 3600,
                allowed_scopes=("human:ratify",),
            )

            app_path = tmp_repo / "GOVERNANCE_APPROVAL_RECORD.json"
            app_data = json.loads(app_path.read_text(encoding="utf-8"))
            signed_by_ai = sign_governance_approval(
                human_keypair=ai_kp,
                human_cert=ai_cert,
                approval_record=app_data,
                signed_at_utc="2026-12-01T12:00:00Z",
            )
            app_path.write_text(json.dumps(signed_by_ai, ensure_ascii=False, indent=2), encoding="utf-8")
            _reseal_temp_dir(tmp_repo)

            report = evaluate_network_integrity(
                tmp_repo,
                human_public_chain=[root_cert, rt_cert, ai_cert],
            )
            self.assertFalse(report["human_approval_verified"])
            self.assertEqual(report["human_approval_reason"], "AI_ROLE_FORBIDDEN")
            self.assertFalse(report["production_authorized"])
            self.assertEqual(report["verdict"], "BLOCKED_AWAITING_HUMAN_GATES")

    def test_break_05_4_full_human_gates_in_temp_fixture_unlocks_ready_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_repo = Path(tmpdir) / "repo"
            _copy_repo_to_temp(tmp_repo)

            now_ts = time.time()
            root_kp = generate_p256_keypair()
            runtime_kp = generate_p256_keypair()
            human_kp = generate_p256_keypair()
            root_cert = issue_certificate(
                issuer_keypair=root_kp,
                issuer_cert_id="ROOT-1",
                cert_id="ROOT-1",
                tier="ROOT",
                subject_id="root",
                subject_role="root_ca",
                subject_keypair=root_kp,
                not_before_ts=now_ts - 60,
                not_after_ts=now_ts + 3600,
                allowed_scopes=("ca:issue",),
            )
            rt_cert = issue_certificate(
                issuer_keypair=root_kp,
                issuer_cert_id="ROOT-1",
                cert_id="RT-1",
                tier="RUNTIME",
                subject_id="rt",
                subject_role="runtime_ca",
                subject_keypair=runtime_kp,
                not_before_ts=now_ts - 60,
                not_after_ts=now_ts + 3600,
                allowed_scopes=("ca:issue", "human:ratify"),
            )
            human_cert = issue_certificate(
                issuer_keypair=runtime_kp,
                issuer_cert_id="RT-1",
                cert_id="HUMAN-1",
                tier="EPHEMERAL",
                subject_id="Jean-François Gadbois",
                subject_role="human_authority_direction",
                subject_keypair=human_kp,
                not_before_ts=now_ts - 60,
                not_after_ts=now_ts + 3600,
                allowed_scopes=("human:ratify",),
            )

            app_path = tmp_repo / "GOVERNANCE_APPROVAL_RECORD.json"
            app_data = json.loads(app_path.read_text(encoding="utf-8"))
            app_data["direction_review_minutes_ref"] = "PV-FIXTURE-01"
            app_path.write_text(
                json.dumps(
                    sign_governance_approval(
                        human_keypair=human_kp,
                        human_cert=human_cert,
                        approval_record=app_data,
                        signed_at_utc="2026-12-01T12:00:00Z",
                    ),
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )

            comp_path = tmp_repo / "COMPETENCE_REGISTER.json"
            comp_data = json.loads(comp_path.read_text(encoding="utf-8"))
            comp_data["evidence_records"] = [{"record_id": "COMP-001", "role_id": "local_operator"}]
            comp_path.write_text(json.dumps(comp_data, ensure_ascii=False, indent=2), encoding="utf-8")

            reg_path = tmp_repo / "audit_register.jsonl"
            updated_rows = []
            for ln in reg_path.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                row = json.loads(ln)
                row["status"] = "EVIDENCED"
                updated_rows.append(json.dumps(row, ensure_ascii=False, sort_keys=True))
            reg_path.write_text("\n".join(updated_rows) + "\n", encoding="utf-8")

            _reseal_temp_dir(tmp_repo)
            report = evaluate_network_integrity(
                tmp_repo,
                ledger_status={"chain_valid": True, "signatures_valid": True, "split_brain_detected": False},
                human_public_chain=[root_cert, rt_cert, human_cert],
            )
            self.assertTrue(report["manifest_ok"])
            self.assertTrue(report["human_approval_verified"])
            self.assertTrue(report["competence_evidenced"])
            self.assertEqual(report["open_clauses"], [])
            self.assertTrue(report["production_authorized"])
            self.assertEqual(report["verdict"], "READY_FOR_NETWORK_PROMOTION")

    def test_break_05_5_sidecar_http_audit_integrity_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            server = SupelaSidecarServer(
                db_path=Path(tmpdir) / "integrity.sqlite3",
                host="127.0.0.1",
                port=0,
                repo_dir=BASE_DIR,
            )
            host, port = server.start()
            try:
                code, report = _http_get_json(f"http://{host}:{port}/audit/integrity")
                self.assertEqual(code, 200)
                self.assertTrue(report["manifest_ok"])
                self.assertTrue(report["ledger_checked"])
                self.assertTrue(report["ledger_ok"])
                self.assertFalse(report["production_authorized"])
                self.assertEqual(report["verdict"], "BLOCKED_AWAITING_HUMAN_GATES")
            finally:
                server.shutdown()


if __name__ == "__main__":
    unittest.main()
