"""Validateur fail-closed ISO/IEC 42001:2023 pour Supela AIMS Audit (100 % stdlib, 0$ PMU)."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import seal_aims_manifest

ROOT = Path(__file__).resolve().parent

EXPECTED_CORE_IDS: frozenset[str] = frozenset(
    {
        "AUD-4.1",
        "AUD-4.2",
        "AUD-4.3",
        "AUD-4.4",
        "AUD-5.1",
        "AUD-5.2",
        "AUD-5.3",
        "AUD-6.1.1",
        "AUD-6.1.2",
        "AUD-6.1.3",
        "AUD-6.1.4",
        "AUD-6.2",
        "AUD-6.3",
        "AUD-7.1",
        "AUD-7.2",
        "AUD-7.3",
        "AUD-7.4",
        "AUD-7.5",
        "AUD-8.1",
        "AUD-8.2",
        "AUD-8.3",
        "AUD-8.4",
        "AUD-9.1",
        "AUD-9.2",
        "AUD-9.3",
        "AUD-10.1",
        "AUD-10.2",
    }
)

ALLOWED_SOA_DECISIONS: frozenset[str] = frozenset(
    {"APPLICABLE_CANDIDAT", "EXCLUE_CANDIDAT", "NON_TRANCHEE", "QUARANTINED"}
)
ALLOWED_SOA_STATUSES: frozenset[str] = frozenset(
    {"PLANNED", "PARTIAL_CANDIDATE", "DRAFT_A_COMPLETER", "QUARANTINED"}
)
FORBIDDEN_CLAIM_STATUSES: frozenset[str] = frozenset({"COMPLIANT", "CERTIFIED", "APPROVED", "CLOSED"})
ALLOWED_REGISTER_STATUSES: frozenset[str] = frozenset(
    {"OPEN", "PARTIAL", "EVIDENCED", "NONCONFORMITY", "NOT_APPLICABLE"}
)

REQUIRED_SCHEMAS: tuple[str, ...] = (
    "schemas/soa.schema.json",
    "schemas/audit_register_row.schema.json",
    "schemas/risk_register_row.schema.json",
    "schemas/risk_treatment.schema.json",
    "schemas/manifest_aims.schema.json",
    "schemas/governance_approval.schema.json",
    "schemas/competence_register.schema.json",
    "schemas/tpm_anchor_report.schema.json",
)

# Constructed dynamically so this source file never trips its own secret scanner.
_PEM_PRIVATE_RE = re.compile(r"-----" + r"BEGIN [A-Z0-9 ]*PRIVATE KEY" + r"-----")
_TOKEN_RE = re.compile(r"\b(?:" + r"gh" + r"[po]_[A-Za-z0-9_]{20,}|" + r"github_" + r"pat_[A-Za-z0-9_]{20,})\b")
_Q_REF_RE = re.compile(r"quarantine/Q-\d+\.md")
_PRIVATE_FILE_RE = re.compile(r"(?:^|.*_)private(?:_.*)?\.json$|\.(?:pem|key)$", re.IGNORECASE)


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        obj = json.loads(stripped)
        if not isinstance(obj, dict):
            raise ValueError(f"{path.name}:{idx}: JSONL row must be an object")
        rows.append(obj)
    return rows


def _check_schemas(root: Path) -> Dict[str, Any]:
    missing: List[str] = []
    invalid: List[str] = []
    for rel in REQUIRED_SCHEMAS:
        p = root / rel
        if not p.is_file():
            missing.append(rel)
            continue
        try:
            doc = _read_json(p)
            if not isinstance(doc, dict) or doc.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
                invalid.append(rel)
        except Exception:
            invalid.append(rel)
    ok = not missing and not invalid
    return {
        "check_id": "ISO-SCHEMAS-2020-12",
        "ok": ok,
        "q_verdict": "ETABLI" if ok else "REFUTE",
        "details": {"required": len(REQUIRED_SCHEMAS), "missing": missing, "invalid": invalid},
    }


def _check_soa(root: Path) -> Tuple[Dict[str, Any], Set[str]]:
    errors: List[str] = []
    soa_path = root / "SoA.json"
    if not soa_path.is_file():
        return (
            {
                "check_id": "ISO-6.1.3-SOA",
                "ok": False,
                "q_verdict": "REFUTE",
                "details": {"errors": ["SoA.json missing"]},
            },
            set(),
        )
    soa = _read_json(soa_path)
    if soa.get("clause") != "6.1.3":
        errors.append(f"unexpected clause: {soa.get('clause')}")
    if soa.get("status") != "DRAFT_CANDIDATE_UNRATIFIED":
        errors.append(f"unexpected status: {soa.get('status')}")
    controls = soa.get("controls", [])
    if not isinstance(controls, list) or len(controls) != 38:
        errors.append(f"expected 38 Annex A controls, found {len(controls) if isinstance(controls, list) else 'invalid'}")
    seen_ids: Set[str] = set()
    non_tranchee_count = 0
    quarantined_count = 0
    for ctrl in controls if isinstance(controls, list) else []:
        cid = str(ctrl.get("control_id", ""))
        if not re.match(r"^A\.\d+\.\d+(?:\.\d+)?$", cid):
            errors.append(f"invalid control_id: {cid!r}")
        if cid in seen_ids:
            errors.append(f"duplicate control_id: {cid}")
        seen_ids.add(cid)

        dec = ctrl.get("applicability_decision")
        if dec not in ALLOWED_SOA_DECISIONS:
            errors.append(f"{cid}: invalid applicability_decision={dec!r}")
        if dec == "NON_TRANCHEE":
            non_tranchee_count += 1
        elif dec == "QUARANTINED":
            quarantined_count += 1

        st = str(ctrl.get("implementation_status", ""))
        if st in FORBIDDEN_CLAIM_STATUSES or any(tok in st.upper() for tok in FORBIDDEN_CLAIM_STATUSES):
            errors.append(f"{cid}: forbidden status claim {st!r}")
        if st not in ALLOWED_SOA_STATUSES:
            errors.append(f"{cid}: invalid implementation_status={st!r}")

    ok = not errors
    return (
        {
            "check_id": "ISO-6.1.3-SOA",
            "ok": ok,
            "q_verdict": "ETABLI" if ok else "REFUTE",
            "details": {
                "control_count": len(seen_ids),
                "non_tranchee_count": non_tranchee_count,
                "quarantined_count": quarantined_count,
                "errors": errors,
            },
        },
        seen_ids,
    )


def _check_audit_register_and_cross(root: Path) -> Dict[str, Any]:
    errors: List[str] = []
    reg_path = root / "audit_register.jsonl"
    if not reg_path.is_file():
        return {
            "check_id": "ISO-CLAUSES-REGISTER",
            "ok": False,
            "q_verdict": "REFUTE",
            "details": {"errors": ["audit_register.jsonl missing"]},
        }
    rows = _read_jsonl(reg_path)
    by_id: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        aid = str(row.get("audit_id", ""))
        if aid in by_id:
            errors.append(f"duplicate audit_id: {aid}")
        by_id[aid] = row
        st = str(row.get("status", ""))
        if st in FORBIDDEN_CLAIM_STATUSES:
            errors.append(f"{aid}: forbidden status={st}")
        elif st not in ALLOWED_REGISTER_STATUSES:
            errors.append(f"{aid}: unknown status={st}")
    if set(by_id.keys()) != EXPECTED_CORE_IDS:
        errors.append(
            f"audit_id mismatch: missing={sorted(EXPECTED_CORE_IDS - set(by_id.keys()))}, "
            f"extra={sorted(set(by_id.keys()) - EXPECTED_CORE_IDS)}"
        )

    # Cross-check with RISK_TREATMENT.json and REGISTRE_PREUVES.json
    rt_path = root / "RISK_TREATMENT.json"
    if rt_path.is_file():
        rt = _read_json(rt_path)
        for risk in rt.get("risks", []):
            for action in risk.get("open_organizational_actions", []):
                for ref_id in re.findall(r"AUD-\d+(?:\.\d+)+", str(action)):
                    if ref_id not in by_id:
                        errors.append(f"RISK_TREATMENT references unknown {ref_id}")
    else:
        errors.append("RISK_TREATMENT.json missing")

    rp_path = root / "complements_42001" / "records" / "REGISTRE_PREUVES.json"
    if rp_path.is_file():
        rp = _read_json(rp_path)
        if rp.get("approved") is True:
            errors.append("REGISTRE_PREUVES.json unexpectedly marked approved=true")
        for item in rp.get("items", []):
            clause = str(item.get("clause_or_control", ""))
            if not clause.startswith("A.") and f"AUD-{clause}" not in by_id:
                errors.append(f"REGISTRE_PREUVES references unknown clause {clause}")
    else:
        errors.append("complements_42001/records/REGISTRE_PREUVES.json missing")

    ok = not errors
    return {
        "check_id": "ISO-CLAUSES-REGISTER",
        "ok": ok,
        "q_verdict": "ETABLI" if ok else "REFUTE",
        "details": {"clause_count": len(by_id), "errors": errors},
    }


def _check_risk_alignment(root: Path, soa_ids: Set[str]) -> Dict[str, Any]:
    errors: List[str] = []
    rr_path = root / "AI_RISK_REGISTER.jsonl"
    rt_path = root / "RISK_TREATMENT.json"
    if not rr_path.is_file() or not rt_path.is_file():
        return {
            "check_id": "ISO-6.1.2-RISK-ALIGNMENT",
            "ok": False,
            "q_verdict": "REFUTE",
            "details": {"errors": ["AI_RISK_REGISTER.jsonl or RISK_TREATMENT.json missing"]},
        }
    reg_risks: Dict[str, Dict[str, Any]] = {}
    for row in _read_jsonl(rr_path):
        rid = str(row.get("risk_id", ""))
        if row.get("record_type") == "RISK":
            reg_risks[rid] = row
            l_val = row.get("likelihood")
            s_val = row.get("severity")
            m_val = row.get("autonomy_factor")
            inh = row.get("inherent_score")
            if not (isinstance(l_val, int) and isinstance(s_val, int) and isinstance(m_val, (int, float))):
                errors.append(f"{rid}: missing numeric likelihood/severity/autonomy_factor")
            else:
                expected = min(25, round(l_val * s_val * m_val))
                if inh != expected:
                    errors.append(f"{rid}: inherent_score={inh} != expected min(25, round({l_val}*{s_val}*{m_val}))={expected}")

    rt = _read_json(rt_path)
    if rt.get("status") != "DRAFT_CANDIDATE_UNRATIFIED":
        errors.append(f"RISK_TREATMENT status={rt.get('status')!r}")
    rt_risks: Dict[str, Dict[str, Any]] = {str(r.get("risk_id", "")): r for r in rt.get("risks", [])}
    if set(reg_risks.keys()) != set(rt_risks.keys()):
        errors.append(
            f"risk_id mismatch register vs treatment: missing={sorted(set(reg_risks) - set(rt_risks))}, "
            f"extra={sorted(set(rt_risks) - set(reg_risks))}"
        )
    for rid, r_reg in reg_risks.items():
        r_trt = rt_risks.get(rid)
        if not r_trt:
            continue
        if r_reg.get("inherent_score") != r_trt.get("inherent_score"):
            errors.append(f"{rid}: inherent_score mismatch {r_reg.get('inherent_score')} vs {r_trt.get('inherent_score')}")
        if float(r_reg.get("autonomy_factor", -1)) != float(r_trt.get("autonomy_factor", -2)):
            errors.append(f"{rid}: autonomy_factor mismatch")
        for cid in r_trt.get("mapped_soa_controls", []):
            if soa_ids and cid not in soa_ids:
                errors.append(f"{rid}: mapped_soa_control {cid} missing from SoA.json")

    ok = not errors
    return {
        "check_id": "ISO-6.1.2-RISK-ALIGNMENT",
        "ok": ok,
        "q_verdict": "ETABLI" if ok else "REFUTE",
        "details": {"risk_count": len(reg_risks), "errors": errors},
    }


def _check_referential_integrity(root: Path) -> Dict[str, Any]:
    errors: List[str] = []
    q_ref_count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if path.suffix.lower() not in {".md", ".json", ".jsonl"}:
            continue
        text = path.read_text(encoding="utf-8")
        for ref in _Q_REF_RE.findall(text):
            q_ref_count += 1
            if not (root / ref).is_file():
                errors.append(f"{path.relative_to(root).as_posix()}: broken ref {ref}")

    rp_path = root / "complements_42001" / "records" / "REGISTRE_PREUVES.json"
    rp_count = 0
    if rp_path.is_file():
        rp = _read_json(rp_path)
        for item in rp.get("items", []):
            for ev in item.get("evidence", []):
                rp_count += 1
                if not (root / ev).exists():
                    errors.append(f"REGISTRE_PREUVES missing path: {ev}")

    ok = not errors
    return {
        "check_id": "ISO-REFERENTIAL-INTEGRITY",
        "ok": ok,
        "q_verdict": "ETABLI" if ok else "REFUTE",
        "details": {"quarantine_refs_checked": q_ref_count, "evidence_paths_checked": rp_count, "errors": errors},
    }


def _check_secrets_hygiene(root: Path) -> Dict[str, Any]:
    errors: List[str] = []
    scanned = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        rel = path.relative_to(root).as_posix()
        if _PRIVATE_FILE_RE.search(path.name):
            errors.append(f"forbidden private key filename in repo: {rel}")
            continue
        if path.suffix.lower() in {".tsq", ".tsr", ".sqlite3", ".db", ".pyc"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            errors.append(f"non-UTF-8 text file: {rel}")
            continue
        scanned += 1
        if _PEM_PRIVATE_RE.search(text):
            errors.append(f"private key PEM material detected in {rel}")
        if _TOKEN_RE.search(text):
            errors.append(f"credential token pattern detected in {rel}")

    ok = not errors
    return {
        "check_id": "ISO-SECRETS-HYGIENE",
        "ok": ok,
        "q_verdict": "ETABLI" if ok else "REFUTE",
        "details": {"files_scanned": scanned, "errors": errors},
    }


def _check_encoding_and_lf(root: Path) -> Dict[str, Any]:
    errors: List[str] = []
    checked = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in seal_aims_manifest.EXCLUDED_DIRS for part in path.parts):
            continue
        if path.name == "MANIFEST_AIMS.sha256.json" or path.name in seal_aims_manifest.EXCLUDED_FILENAMES:
            continue
        if path.suffix.lower() not in seal_aims_manifest.INCLUDED_SUFFIXES:
            continue
        checked += 1
        raw = path.read_bytes()
        rel = path.relative_to(root).as_posix()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"UTF-8 BOM forbidden: {rel}")
        if b"\r" in raw:
            errors.append(f"CRLF byte found (LF required): {rel}")
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"invalid UTF-8: {rel}")

    ok = not errors
    return {
        "check_id": "ISO-ENCODING-LF",
        "ok": ok,
        "q_verdict": "ETABLI" if ok else "REFUTE",
        "details": {"files_checked": checked, "errors": errors},
    }


def _collect_human_gates(root: Path) -> List[Dict[str, str]]:
    gates: List[Dict[str, str]] = []
    gov_path = root / "GOVERNANCE_APPROVAL_RECORD.json"
    if gov_path.is_file():
        gov = _read_json(gov_path)
        gates.append(
            {
                "gate_id": "AUD-5.1/AUD-9.3",
                "status": "HUMAN_GATE_PENDING",
                "q_verdict": "INCONNU",
                "reason": (
                    f"status={gov.get('status')}; signature exists ({gov.get('signed_at_utc')}) "
                    "but does not cover updated corpus and public PKI chain is outside repo."
                ),
            }
        )
    comp_path = root / "COMPETENCE_REGISTER.json"
    if comp_path.is_file():
        comp = _read_json(comp_path)
        recs = comp.get("evidence_records", [])
        gates.append(
            {
                "gate_id": "AUD-7.2",
                "status": "HUMAN_GATE_PENDING" if not recs else "HUMAN_EVIDENCE_RECORDED",
                "q_verdict": "INCONNU" if not recs else "ETABLI",
                "reason": f"evidence_records={len(recs)} ({comp.get('status')}).",
            }
        )
    gates.append(
        {
            "gate_id": "AUD-9.2",
            "status": "HUMAN_GATE_PENDING",
            "q_verdict": "INCONNU",
            "reason": "Independent internal auditor mandate still OPEN.",
        }
    )
    soa_path = root / "SoA.json"
    if soa_path.is_file():
        soa = _read_json(soa_path)
        pending = sum(1 for c in soa.get("controls", []) if c.get("applicability_decision") == "NON_TRANCHEE")
        gates.append(
            {
                "gate_id": "ISO-6.1.3-SOA-DECISIONS",
                "status": "HUMAN_GATE_PENDING" if pending > 0 else "HUMAN_DECIDED",
                "q_verdict": "INCONNU" if pending > 0 else "ETABLI",
                "reason": f"{pending} Annex A controls remain NON_TRANCHEE.",
            }
        )
    gates.append(
        {
            "gate_id": "SILICON-TPM-2.0",
            "status": "HARDWARE_GATE_PENDING",
            "q_verdict": "INCONNU",
            "reason": "Hardware quote via tpm2_checkquote required for physical silicon binding.",
        }
    )
    return gates


def validate_aims_repository(root: Path = ROOT) -> Dict[str, Any]:
    """Exécute tous les contrôles mécaniques ISO/IEC 42001 en mode fail-closed."""
    root = root.resolve()
    checks: List[Dict[str, Any]] = []
    checks.append(_check_schemas(root))
    soa_check, soa_ids = _check_soa(root)
    checks.append(soa_check)
    checks.append(_check_audit_register_and_cross(root))
    checks.append(_check_risk_alignment(root, soa_ids))
    checks.append(_check_referential_integrity(root))
    checks.append(_check_secrets_hygiene(root))
    checks.append(_check_encoding_and_lf(root))

    all_ok = all(c["ok"] for c in checks)
    human_gates = _collect_human_gates(root)
    return {
        "schema": "supela-aims-iso-validator/1.0",
        "normative_status": "DRAFT_CANDIDATE_UNRATIFIED",
        "compliant_claimed": False,
        "mechanical_checks_ok": all_ok,
        "q_operator_mechanical": "ETABLI" if all_ok else "REFUTE",
        "q_operator_certification": "INCONNU",
        "checks": checks,
        "human_and_silicon_gates": human_gates,
    }


def write_csv_report(report: Dict[str, Any], csv_path: Path) -> None:
    """Exporte le rapport normé CSV (LF uniquement)."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(["test_id", "scenario", "expected_verdict", "actual_verdict", "exit_code", "q_operator"])
        for chk in report["checks"]:
            ok = bool(chk["ok"])
            writer.writerow(
                [
                    chk["check_id"],
                    "mechanical_validation",
                    "PASS",
                    "PASS" if ok else "FAIL",
                    0 if ok else 1,
                    chk["q_verdict"],
                ]
            )
        for gate in report["human_and_silicon_gates"]:
            writer.writerow(
                [
                    gate["gate_id"],
                    gate["status"].lower(),
                    "HUMAN_OR_HARDWARE_GATE",
                    gate["status"],
                    0,
                    gate["q_verdict"],
                ]
            )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Validateur fail-closed ISO/IEC 42001:2023 Supela AIMS.")
    parser.add_argument("--root", type=Path, default=ROOT, help="Répertoire racine AIMS à valider")
    parser.add_argument("--strict", action="store_true", help="Échoue (exit 1) sur toute violation mécanique")
    parser.add_argument("--json", action="store_true", help="Affiche uniquement le JSON structuré")
    parser.add_argument("--report-csv", type=Path, default=None, help="Chemin d'export CSV normé")
    args = parser.parse_args(argv)

    report = validate_aims_repository(args.root)
    if args.report_csv is not None:
        write_csv_report(report, args.report_csv)

    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.strict and not report["mechanical_checks_ok"]:
        return 1
    return 0 if report["mechanical_checks_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
