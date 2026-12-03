"""Génère ou vérifie le manifeste SHA-256 du paquet d'audit supela_aims_audit."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = ROOT / "MANIFEST_AIMS.sha256.json"
INCLUDED_SUFFIXES = {".py", ".md", ".json", ".jsonl", ".cff"}
EXCLUDED_DIRS = {"__pycache__", ".git"}
EXCLUDED_FILENAMES = {
    "MANIFEST_AIMS.sha256.json",
    "TIMESTAMP_RFC3161.json",
    # Sorties de run non reproductibles (clés éphémères, port, latences).
    # Elles restent dans le dépôt pour les tests d'invariants, hors empreinte.
    "sidecar_benchmark_report.json",
    "break_02_events.jsonl",
}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_files() -> dict[str, str]:
    entries: dict[str, str] = {}
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        if path == MANIFEST_PATH or path.name in EXCLUDED_FILENAMES:
            continue
        if path.suffix.lower() not in INCLUDED_SUFFIXES:
            continue
        rel = path.relative_to(ROOT).as_posix()
        entries[rel] = _sha256_file(path)
    return entries


def _bundle_digest(files: dict[str, str]) -> str:
    canonical = json.dumps(files, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def seal() -> dict[str, object]:
    files = _collect_files()
    manifest: dict[str, object] = {
        "manifest_id": "SUPELA-AIMS-AUDIT-v0.6.3-draft",
        "version": "0.6.3-draft",
        "status": "DRAFT_CANDIDATE_UNRATIFIED",
        "file_count": len(files),
        "files": files,
        "bundle_sha256": _bundle_digest(files),
    }
    MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"MANIFEST SEALED: {len(files)} files, bundle_sha256={manifest['bundle_sha256']}")
    return manifest


def verify() -> int:
    if not MANIFEST_PATH.exists():
        print("MANIFEST MISSING")
        return 1
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    expected_files: dict[str, str] = manifest.get("files", {})
    actual_files = _collect_files()

    if set(expected_files.keys()) != set(actual_files.keys()):
        missing = sorted(set(expected_files.keys()) - set(actual_files.keys()))
        extra = sorted(set(actual_files.keys()) - set(expected_files.keys()))
        print(f"MANIFEST MISMATCH: missing={missing}, extra={extra}")
        return 1

    mismatches = [k for k, v in expected_files.items() if actual_files.get(k) != v]
    if mismatches:
        print(f"MANIFEST HASH MISMATCH: {mismatches}")
        return 1

    if _bundle_digest(actual_files) != manifest.get("bundle_sha256"):
        print("MANIFEST BUNDLE HASH MISMATCH")
        return 1

    print(f"MANIFEST OK: {len(actual_files)} files verified, bundle_sha256={manifest['bundle_sha256']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Seal or verify Supela AIMS Audit SHA-256 manifest.")
    parser.add_argument("--verify", action="store_true", help="Verify files against MANIFEST_AIMS.sha256.json")
    args = parser.parse_args()
    if args.verify:
        return verify()
    seal()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
