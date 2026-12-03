"""Outil CLI Python stdlib (0$ PMU) pour dépôt Zenodo API et injection de DOI officiel."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent
ZENODO_PROD_API = "https://zenodo.org/api"
ZENODO_SANDBOX_API = "https://sandbox.zenodo.org/api"
DOI_PATTERN = re.compile(r"^10\.5281/zenodo\.[0-9]+$")
EXCLUDED_ZIP_DIRS = {".git", "__pycache__", ".venv", "venv", "supela_human_keys"}
EXCLUDED_ZIP_SUFFIXES = {".pyc", ".pyo", ".pyd", ".key", ".pem", ".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".zip"}


def validate_zenodo_doi(doi: str) -> str:
    cleaned = doi.strip()
    if not DOI_PATTERN.fullmatch(cleaned):
        raise ValueError(f"Format de DOI Zenodo invalide (attendu 10.5281/zenodo.<chiffres>) : {doi!r}")
    return cleaned


def load_zenodo_metadata(zenodo_json_path: Path = ROOT / ".zenodo.json") -> Dict[str, Any]:
    """Charge .zenodo.json et retourne un payload compatible avec /api/deposit/depositions."""
    raw = json.loads(zenodo_json_path.read_text(encoding="utf-8"))
    return {"metadata": raw}


def _should_exclude_from_zip(rel_path: Path) -> bool:
    if any(part in EXCLUDED_ZIP_DIRS for part in rel_path.parts):
        return True
    name_lower = rel_path.name.lower()
    if "private" in name_lower:
        return True
    if rel_path.suffix.lower() in EXCLUDED_ZIP_SUFFIXES:
        return True
    return False


def build_clean_source_zip(repo_dir: Path, out_zip_path: Path) -> List[str]:
    """Construit une archive ZIP propre sans .git, __pycache__, SQLite ni clés privées."""
    included: List[str] = []
    with zipfile.ZipFile(out_zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(repo_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(repo_dir)
            if _should_exclude_from_zip(rel):
                continue
            arcname = f"{repo_dir.name}/{rel.as_posix()}"
            zf.write(path, arcname=arcname)
            included.append(rel.as_posix())
    return included


def _api_json_request(url: str, *, method: str, token: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url=url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as err:
        with err:
            body = err.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Zenodo API HTTP {err.code}: {body}") from err


def _bucket_upload_file(bucket_url: str, file_path: Path, *, token: str) -> Dict[str, Any]:
    target_url = f"{bucket_url.rstrip('/')}/{urllib.parse.quote(file_path.name)}"
    raw = file_path.read_bytes()
    req = urllib.request.Request(
        url=target_url,
        data=raw,
        method="PUT",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(raw)),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        with err:
            body = err.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Zenodo upload HTTP {err.code} ({file_path.name}): {body}") from err


def deposit_to_zenodo(
    *,
    repo_dir: Path = ROOT,
    sandbox: bool = False,
    publish: bool = False,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """Crée un dépôt Zenodo depuis .zenodo.json, téléverse l'archive scellée et publie si demandé."""
    resolved_token = (token if token is not None else os.environ.get("ZENODO_TOKEN", "")).strip()
    if not resolved_token:
        raise RuntimeError("ZENODO_TOKEN_MISSING: définissez $env:ZENODO_TOKEN dans votre terminal.")

    base_api = ZENODO_SANDBOX_API if sandbox else ZENODO_PROD_API
    meta_payload = load_zenodo_metadata(repo_dir / ".zenodo.json")
    version = str(meta_payload["metadata"].get("version", "draft"))

    dep = _api_json_request(f"{base_api}/deposit/depositions", method="POST", token=resolved_token, payload=meta_payload)
    dep_id = dep["id"]
    bucket_url = dep["links"]["bucket"]

    uploaded_files: List[str] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        zip_path = Path(tmpdir) / f"supela-aims-audit-{version}.zip"
        build_clean_source_zip(repo_dir, zip_path)
        _bucket_upload_file(bucket_url, zip_path, token=resolved_token)
        uploaded_files.append(zip_path.name)

        for extra_name in ("MANIFEST_AIMS.sha256.json", "TIMESTAMP_RFC3161.json", "TIMESTAMP_RFC3161.tsr"):
            extra_path = repo_dir / extra_name
            if extra_path.is_file():
                _bucket_upload_file(bucket_url, extra_path, token=resolved_token)
                uploaded_files.append(extra_name)

    published_record = dep
    if publish:
        published_record = _api_json_request(
            f"{base_api}/deposit/depositions/{dep_id}/actions/publish",
            method="POST",
            token=resolved_token,
        )

    return {
        "deposition_id": dep_id,
        "published": publish,
        "doi": published_record.get("doi") or dep.get("metadata", {}).get("prereserve_doi", {}).get("doi"),
        "record_url": published_record.get("links", {}).get("record_html") or published_record.get("links", {}).get("html"),
        "uploaded_files": uploaded_files,
        "sandbox": sandbox,
    }


def apply_doi_to_files(doi: str, *, repo_dir: Path = ROOT) -> Dict[str, Any]:
    """Injecte un DOI Zenodo officiel validé dans CITATION.cff, citation.bib et orcid_work_v3.json."""
    valid_doi = validate_zenodo_doi(doi)
    doi_url = f"https://doi.org/{valid_doi}"
    updated: List[str] = []

    # 1. CITATION.cff
    cff_path = repo_dir / "CITATION.cff"
    if cff_path.is_file():
        cff_lines = cff_path.read_text(encoding="utf-8").splitlines()
        new_cff_lines: List[str] = []
        replaced_doi = False
        for line in cff_lines:
            if line.startswith("doi:"):
                new_cff_lines.append(f'doi: "{valid_doi}"')
                replaced_doi = True
            else:
                new_cff_lines.append(line)
                if not replaced_doi and line.startswith("date-released:"):
                    new_cff_lines.append(f'doi: "{valid_doi}"')
                    replaced_doi = True
        if not replaced_doi:
            new_cff_lines.append(f'doi: "{valid_doi}"')
        cff_path.write_text("\n".join(new_cff_lines) + "\n", encoding="utf-8", newline="\n")
        updated.append(cff_path.name)

    # 2. citation.bib
    bib_path = repo_dir / "citation.bib"
    if bib_path.is_file():
        bib_text = bib_path.read_text(encoding="utf-8")
        if re.search(r"(?m)^\s*doi\s*=", bib_text):
            bib_text = re.sub(r"(?m)^(\s*doi\s*=\s*)\{[^}]*\}", rf"\1{{{valid_doi}}}", bib_text)
        else:
            bib_text = re.sub(
                r"(?m)^(\s*url\s*=.*)$",
                rf"  doi          = {{{valid_doi}}},\n\1",
                bib_text,
                count=1,
            )
        bib_path.write_text(bib_text, encoding="utf-8", newline="\n")
        updated.append(bib_path.name)

    # 3. orcid_work_v3.json
    orcid_path = repo_dir / "orcid_work_v3.json"
    if orcid_path.is_file():
        orcid_data = json.loads(orcid_path.read_text(encoding="utf-8"))
        ext_ids = orcid_data.setdefault("work", {}).setdefault("external-ids", {}).setdefault("external-id", [])
        doi_entry = {
            "external-id-type": "doi",
            "external-id-value": valid_doi,
            "external-id-url": {"value": doi_url},
            "external-id-relationship": "self",
        }
        replaced = False
        for idx, item in enumerate(ext_ids):
            if item.get("external-id-type") == "doi":
                ext_ids[idx] = doi_entry
                replaced = True
                break
        if not replaced:
            ext_ids.insert(0, doi_entry)
        orcid_path.write_text(
            json.dumps(orcid_data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        updated.append(orcid_path.name)

    return {"status": "DOI_APPLIED", "doi": valid_doi, "doi_url": doi_url, "updated_files": updated}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Dépôt API Zenodo et mise à jour DOI pour supela_aims_audit.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_dep = sub.add_parser("deposit", help="Créer un dépôt Zenodo via $env:ZENODO_TOKEN")
    p_dep.add_argument("--sandbox", action="store_true", help="Utiliser sandbox.zenodo.org au lieu de zenodo.org")
    p_dep.add_argument("--publish", action="store_true", help="Publier immédiatement le dépôt (brouillon par défaut)")

    p_doi = sub.add_parser("apply-doi", help="Injecter un DOI Zenodo officiel dans CITATION.cff, citation.bib et orcid_work_v3.json")
    p_doi.add_argument("--doi", required=True, help="DOI officiel attribué par Zenodo (ex: 10.5281/zenodo.1234567)")

    args = parser.parse_args(argv)
    if args.command == "deposit":
        try:
            res = deposit_to_zenodo(sandbox=args.sandbox, publish=args.publish)
        except Exception as exc:
            print(json.dumps({"status": "ERROR", "message": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
            return 1
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    try:
        res = apply_doi_to_files(args.doi)
    except Exception as exc:
        print(json.dumps({"status": "ERROR", "message": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(main())
