"""Tests unitaires hors ligne pour zenodo_deposit.py (métadonnées, ZIP propre, DOI, fail-closed)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
import zipfile

import zenodo_deposit

BASE_DIR = Path(__file__).resolve().parent


class TestZenodoDeposit(unittest.TestCase):
    """Vérifie la préparation Zenodo/ORCID et la sécurité des secrets."""

    def test_load_zenodo_metadata_preserves_orcid_and_apache(self) -> None:
        payload = zenodo_deposit.load_zenodo_metadata(BASE_DIR / ".zenodo.json")
        meta = payload["metadata"]
        self.assertEqual(meta["license"], "Apache-2.0")
        self.assertEqual(meta["creators"][0]["orcid"], "0009-0001-5361-6795")
        self.assertEqual(meta["creators"][0]["name"], "Gadbois, Jean-François")

    def test_build_clean_source_zip_excludes_git_sqlite_and_private_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = tmp / "sample_repo"
            (repo / ".git").mkdir(parents=True)
            (repo / ".git" / "config").write_text("[core]\n", encoding="utf-8")
            (repo / "__pycache__").mkdir()
            (repo / "__pycache__" / "mod.pyc").write_bytes(b"pyc")
            (repo / "human_pki_private.json").write_text('{"secret": 1}', encoding="utf-8")
            (repo / "sidecar.sqlite3").write_bytes(b"sqlite")
            (repo / "README.md").write_text("# OK\n", encoding="utf-8")
            (repo / ".zenodo.json").write_text("{}", encoding="utf-8")

            zip_path = tmp / "out.zip"
            included = zenodo_deposit.build_clean_source_zip(repo, zip_path)
            self.assertEqual(set(included), {".zenodo.json", "README.md"})
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("sample_repo/README.md", names)
                self.assertFalse(any("private" in n or ".git" in n or "sqlite3" in n for n in names))

    def test_deposit_fail_closed_without_zenodo_token(self) -> None:
        old = os.environ.pop("ZENODO_TOKEN", None)
        try:
            with self.assertRaises(RuntimeError) as ctx:
                zenodo_deposit.deposit_to_zenodo(repo_dir=BASE_DIR, token="")
            self.assertIn("ZENODO_TOKEN_MISSING", str(ctx.exception))
        finally:
            if old is not None:
                os.environ["ZENODO_TOKEN"] = old

    def test_apply_doi_to_copies_and_reject_invalid_doi(self) -> None:
        with self.assertRaises(ValueError):
            zenodo_deposit.validate_zenodo_doi("10.1234/fake.999")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for fname in ("CITATION.cff", "citation.bib", "orcid_work_v3.json"):
                shutil.copy2(BASE_DIR / fname, tmp / fname)

            res = zenodo_deposit.apply_doi_to_files("10.5281/zenodo.9876543", repo_dir=tmp)
            self.assertEqual(res["doi"], "10.5281/zenodo.9876543")
            self.assertEqual(set(res["updated_files"]), {"CITATION.cff", "citation.bib", "orcid_work_v3.json"})

            cff = (tmp / "CITATION.cff").read_text(encoding="utf-8")
            self.assertIn('doi: "10.5281/zenodo.9876543"', cff)
            self.assertIn("0009-0001-5361-6795", cff)

            bib = (tmp / "citation.bib").read_text(encoding="utf-8")
            self.assertIn("doi          = {10.5281/zenodo.9876543}", bib)

            orcid_doc = json.loads((tmp / "orcid_work_v3.json").read_text(encoding="utf-8"))
            self.assertEqual(orcid_doc["orcid"], "0009-0001-5361-6795")
            doi_ids = [
                x for x in orcid_doc["work"]["external-ids"]["external-id"] if x.get("external-id-type") == "doi"
            ]
            self.assertEqual(len(doi_ids), 1)
            self.assertEqual(doi_ids[0]["external-id-value"], "10.5281/zenodo.9876543")


if __name__ == "__main__":
    unittest.main()
