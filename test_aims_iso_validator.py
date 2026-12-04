"""Tests unitaires fail-closed pour aims_iso_validator.py."""
from __future__ import annotations

import csv
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import aims_iso_validator as validator

BASE_DIR = Path(__file__).resolve().parent


def _copy_repo_for_test(dst: Path) -> None:
    ignore = shutil.ignore_patterns(".git", "__pycache__", "*.pyc")
    shutil.copytree(BASE_DIR, dst, ignore=ignore, dirs_exist_ok=True)


class TestAimsIsoValidator(unittest.TestCase):
    """Vérifie les contrôles mécaniques ISO/IEC 42001 et le mode fail-closed."""

    def test_nominal_repository_passes_and_keeps_gates_inconnu(self) -> None:
        report = validator.validate_aims_repository(BASE_DIR)
        self.assertTrue(report["mechanical_checks_ok"], json.dumps(report, indent=2, ensure_ascii=False))
        self.assertEqual(report["q_operator_mechanical"], "ETABLI")
        self.assertEqual(report["q_operator_certification"], "INCONNU")
        self.assertFalse(report["compliant_claimed"])
        gates = {g["gate_id"]: g for g in report["human_and_silicon_gates"]}
        self.assertEqual(gates["AUD-7.2"]["q_verdict"], "INCONNU")
        self.assertEqual(gates["AUD-9.2"]["q_verdict"], "INCONNU")

    def test_rejects_injected_compliant_status_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _copy_repo_for_test(repo)
            soa_path = repo / "SoA.json"
            soa = json.loads(soa_path.read_text(encoding="utf-8"))
            soa["controls"][0]["implementation_status"] = "COMPLIANT"
            soa_path.write_text(json.dumps(soa, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")

            exit_code = validator.main(["--root", str(repo), "--strict"])
            self.assertEqual(exit_code, 1)

    def test_rejects_broken_quarantine_reference_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _copy_repo_for_test(repo)
            readme = repo / "README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8") + "\nPointeur cassé: quarantine/Q-999.md\n",
                encoding="utf-8",
                newline="\n",
            )
            exit_code = validator.main(["--root", str(repo), "--strict"])
            self.assertEqual(exit_code, 1)

    def test_rejects_private_key_leak_in_temp_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _copy_repo_for_test(repo)
            leak = repo / "leaked_secret.pem"
            pem_header = "-----" + "BEGIN EC PRIVATE KEY" + "-----\nFAKE\n"
            leak.write_text(pem_header, encoding="utf-8", newline="\n")

            exit_code = validator.main(["--root", str(repo), "--strict"])
            self.assertEqual(exit_code, 1)

    def test_csv_report_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "validator.csv"
            exit_code = validator.main(["--root", str(BASE_DIR), "--strict", "--report-csv", str(csv_path)])
            self.assertEqual(exit_code, 0)
            self.assertTrue(csv_path.is_file())
            self.assertNotIn(b"\r", csv_path.read_bytes())
            with csv_path.open("r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            ids = {r["test_id"] for r in rows}
            self.assertIn("ISO-6.1.3-SOA", ids)
            self.assertIn("SILICON-TPM-2.0", ids)


if __name__ == "__main__":
    unittest.main()
