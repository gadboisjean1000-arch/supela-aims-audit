"""Adaptateur d'ancrage silicium TPM 2.0 fail-closed (0$ PMU, Python stdlib)."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence

ROOT = Path(__file__).resolve().parent
DEFAULT_MANIFEST = ROOT / "MANIFEST_AIMS.sha256.json"
SCHEMA_ID = "supela-tpm-anchor/1.0"

_HEX_64_RE = re.compile(r"^[a-f0-9]{64}$")
_NONCE_HEX_RE = re.compile(r"^[a-fA-F0-9]{8,128}$")

RunnerFn = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
WhichFn = Callable[[str], Optional[str]]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _default_runner(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(cmd), capture_output=True, text=True, check=False, timeout=20)


def _detect_tools(which_fn: WhichFn = shutil.which) -> Dict[str, Optional[str]]:
    names = ("tpm2_getcap", "tpm2_pcrextend", "tpm2_quote", "tpm2_checkquote")
    return {name: which_fn(name) for name in names}


def _validate_pcr(pcr: int) -> None:
    if not isinstance(pcr, int) or pcr < 0 or pcr > 23:
        raise ValueError(f"PCR index out of range (0..23): {pcr!r}")


def _validate_nonce_hex(nonce_hex: str) -> str:
    if not isinstance(nonce_hex, str) or len(nonce_hex) % 2 != 0 or not _NONCE_HEX_RE.match(nonce_hex):
        raise ValueError("nonce_hex must be an even-length hexadecimal string (8..128 hex chars)")
    return nonce_hex.lower()


def _load_manifest_bundle_sha256(manifest_path: Path) -> str:
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    digest = str(data.get("bundle_sha256", "")).lower()
    if not _HEX_64_RE.match(digest):
        raise ValueError(f"Invalid bundle_sha256 in {manifest_path}")
    return digest


def probe_tpm(*, which_fn: WhichFn = shutil.which, runner: RunnerFn = _default_runner) -> Dict[str, Any]:
    """Sonde la présence TPM 2.0 sans jamais fabriquer hardware_bound=True ni ETABLI."""
    tools = _detect_tools(which_fn)
    tpm_present = False
    probe_details: Dict[str, Any] = {}

    if os.name == "nt":
        ps_exe = which_fn("pwsh") or which_fn("powershell")
        if ps_exe:
            proc = runner(
                [
                    ps_exe,
                    "-NoProfile",
                    "-Command",
                    "try { Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated,ManufacturerVersion | ConvertTo-Json -Compress } catch { '{}' }",
                ]
            )
            probe_details["windows_get_tpm_rc"] = proc.returncode
            raw = (proc.stdout or "").strip()
            if proc.returncode == 0 and raw.startswith("{"):
                try:
                    info = json.loads(raw)
                    for k, v in list(info.items()):
                        if isinstance(v, str):
                            info[k] = v.rstrip("\x00")
                    tpm_present = info.get("TpmPresent") is True
                    probe_details["windows_tpm"] = info
                except json.JSONDecodeError:
                    probe_details["windows_tpm_parse_error"] = True
    else:
        dev_exists = Path("/dev/tpmrm0").exists() or Path("/dev/tpm0").exists()
        probe_details["linux_tpm_device"] = dev_exists
        if dev_exists:
            tpm_present = True
        if tools.get("tpm2_getcap"):
            proc = runner([tools["tpm2_getcap"], "properties-fixed"])
            probe_details["tpm2_getcap_rc"] = proc.returncode
            if proc.returncode == 0:
                tpm_present = True

    return {
        "schema": SCHEMA_ID,
        "command": "probe",
        "timestamp_utc": _utc_now_iso(),
        "platform": platform.platform(),
        "tpm_present": tpm_present,
        "hardware_bound": False,
        "status": "TPM_PRESENT_UNATTESTED" if tpm_present else "TPM_ABSENT_OR_UNAVAILABLE",
        "q_verdict": "INCONNU",
        "pcr_index": None,
        "target_sha256": None,
        "nonce_hex": None,
        "tools_detected": tools,
        "details": probe_details,
    }


def anchor_manifest_to_tpm(
    *,
    manifest_path: Path = DEFAULT_MANIFEST,
    pcr: int = 16,
    ak_ctx: Path,
    nonce_hex: str,
    out_dir: Path,
    which_fn: WhichFn = shutil.which,
    runner: RunnerFn = _default_runner,
) -> tuple[int, Dict[str, Any]]:
    """Étend le PCR et produit une quote TPM 2.0 en mode strictement fail-closed."""
    _validate_pcr(pcr)
    norm_nonce = _validate_nonce_hex(nonce_hex)
    target_sha = _load_manifest_bundle_sha256(manifest_path)
    tools = _detect_tools(which_fn)

    if not tools.get("tpm2_pcrextend") or not tools.get("tpm2_quote"):
        return 1, {
            "schema": SCHEMA_ID,
            "command": "anchor",
            "timestamp_utc": _utc_now_iso(),
            "platform": platform.platform(),
            "tpm_present": False,
            "hardware_bound": False,
            "status": "TPM_ANCHOR_FAILED_CLOSED",
            "q_verdict": "INCONNU",
            "pcr_index": pcr,
            "target_sha256": target_sha,
            "nonce_hex": norm_nonce,
            "tools_detected": tools,
            "details": {"error": "TPM2_TOOLS_MISSING (tpm2_pcrextend and tpm2_quote required)"},
        }

    if not ak_ctx.is_file():
        return 1, {
            "schema": SCHEMA_ID,
            "command": "anchor",
            "timestamp_utc": _utc_now_iso(),
            "platform": platform.platform(),
            "tpm_present": False,
            "hardware_bound": False,
            "status": "TPM_ANCHOR_FAILED_CLOSED",
            "q_verdict": "INCONNU",
            "pcr_index": pcr,
            "target_sha256": target_sha,
            "nonce_hex": norm_nonce,
            "tools_detected": tools,
            "details": {"error": f"AK_CTX_MISSING: {ak_ctx}"},
        }

    out_dir.mkdir(parents=True, exist_ok=True)
    quote_path = out_dir / "quote_pi0.bin"
    sig_path = out_dir / "sig_pi0.bin"

    ext_proc = runner([tools["tpm2_pcrextend"], f"{pcr}:sha256={target_sha}"])
    if ext_proc.returncode != 0:
        return 1, {
            "schema": SCHEMA_ID,
            "command": "anchor",
            "timestamp_utc": _utc_now_iso(),
            "platform": platform.platform(),
            "tpm_present": True,
            "hardware_bound": False,
            "status": "TPM_ANCHOR_FAILED_CLOSED",
            "q_verdict": "REFUTE",
            "pcr_index": pcr,
            "target_sha256": target_sha,
            "nonce_hex": norm_nonce,
            "tools_detected": tools,
            "details": {"error": "TPM2_PCREXTEND_FAILED", "rc": ext_proc.returncode, "stderr": ext_proc.stderr},
        }

    quote_proc = runner(
        [
            tools["tpm2_quote"],
            "-c",
            str(ak_ctx),
            "-l",
            f"sha256:{pcr}",
            "-q",
            norm_nonce,
            "-m",
            str(quote_path),
            "-s",
            str(sig_path),
        ]
    )
    if quote_proc.returncode != 0:
        return 1, {
            "schema": SCHEMA_ID,
            "command": "anchor",
            "timestamp_utc": _utc_now_iso(),
            "platform": platform.platform(),
            "tpm_present": True,
            "hardware_bound": False,
            "status": "TPM_ANCHOR_FAILED_CLOSED",
            "q_verdict": "REFUTE",
            "pcr_index": pcr,
            "target_sha256": target_sha,
            "nonce_hex": norm_nonce,
            "tools_detected": tools,
            "details": {"error": "TPM2_QUOTE_FAILED", "rc": quote_proc.returncode, "stderr": quote_proc.stderr},
        }

    return 0, {
        "schema": SCHEMA_ID,
        "command": "anchor",
        "timestamp_utc": _utc_now_iso(),
        "platform": platform.platform(),
        "tpm_present": True,
        "hardware_bound": False,
        "status": "TPM_QUOTED_UNVERIFIED",
        "q_verdict": "INCONNU",
        "pcr_index": pcr,
        "target_sha256": target_sha,
        "nonce_hex": norm_nonce,
        "tools_detected": tools,
        "details": {
            "quote_file": str(quote_path),
            "sig_file": str(sig_path),
            "next_step": "Run verify with tpm2_checkquote to promote hardware_bound=true",
        },
    }


def verify_tpm_quote(
    *,
    ak_pub: Path,
    quote_path: Path,
    sig_path: Path,
    pcr: int = 16,
    nonce_hex: str,
    which_fn: WhichFn = shutil.which,
    runner: RunnerFn = _default_runner,
) -> tuple[int, Dict[str, Any]]:
    """Vérifie une quote TPM 2.0 via tpm2_checkquote (ETABLI uniquement si exit 0)."""
    _validate_pcr(pcr)
    norm_nonce = _validate_nonce_hex(nonce_hex)
    tools = _detect_tools(which_fn)

    if not tools.get("tpm2_checkquote"):
        return 1, {
            "schema": SCHEMA_ID,
            "command": "verify",
            "timestamp_utc": _utc_now_iso(),
            "platform": platform.platform(),
            "tpm_present": False,
            "hardware_bound": False,
            "status": "TPM_ANCHOR_FAILED_CLOSED",
            "q_verdict": "INCONNU",
            "pcr_index": pcr,
            "target_sha256": None,
            "nonce_hex": norm_nonce,
            "tools_detected": tools,
            "details": {"error": "TPM2_CHECKQUOTE_MISSING"},
        }

    for label, fpath in (("ak_pub", ak_pub), ("quote", quote_path), ("sig", sig_path)):
        if not fpath.is_file():
            return 1, {
                "schema": SCHEMA_ID,
                "command": "verify",
                "timestamp_utc": _utc_now_iso(),
                "platform": platform.platform(),
                "tpm_present": False,
                "hardware_bound": False,
                "status": "TPM_ANCHOR_FAILED_CLOSED",
                "q_verdict": "INCONNU",
                "pcr_index": pcr,
                "target_sha256": None,
                "nonce_hex": norm_nonce,
                "tools_detected": tools,
                "details": {"error": f"MISSING_ARTIFACT:{label}:{fpath}"},
            }

    proc = runner(
        [
            tools["tpm2_checkquote"],
            "-u",
            str(ak_pub),
            "-m",
            str(quote_path),
            "-s",
            str(sig_path),
            "-l",
            f"sha256:{pcr}",
            "-q",
            norm_nonce,
        ]
    )
    if proc.returncode != 0:
        return 1, {
            "schema": SCHEMA_ID,
            "command": "verify",
            "timestamp_utc": _utc_now_iso(),
            "platform": platform.platform(),
            "tpm_present": True,
            "hardware_bound": False,
            "status": "TPM_ANCHOR_FAILED_CLOSED",
            "q_verdict": "REFUTE",
            "pcr_index": pcr,
            "target_sha256": None,
            "nonce_hex": norm_nonce,
            "tools_detected": tools,
            "details": {"error": "TPM2_CHECKQUOTE_FAILED", "rc": proc.returncode, "stderr": proc.stderr},
        }

    return 0, {
        "schema": SCHEMA_ID,
        "command": "verify",
        "timestamp_utc": _utc_now_iso(),
        "platform": platform.platform(),
        "tpm_present": True,
        "hardware_bound": True,
        "status": "TPM_QUOTE_VERIFIED",
        "q_verdict": "ETABLI",
        "pcr_index": pcr,
        "target_sha256": None,
        "nonce_hex": norm_nonce,
        "tools_detected": tools,
        "details": {"verified_by": "tpm2_checkquote"},
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Ancrage silicium TPM 2.0 fail-closed pour Supela AIMS.")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("probe", help="Sonder prudemment la présence TPM 2.0 (ne fabrique jamais ETABLI)")

    p_anchor = sub.add_parser("anchor", help="Étendre PCR et générer quote_pi0.bin + sig_pi0.bin")
    p_anchor.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    p_anchor.add_argument("--pcr", type=int, default=16)
    p_anchor.add_argument("--ak-ctx", type=Path, required=True)
    p_anchor.add_argument("--nonce", required=True)
    p_anchor.add_argument("--out-dir", type=Path, required=True)

    p_verify = sub.add_parser("verify", help="Vérifier une quote TPM 2.0 hors ligne via tpm2_checkquote")
    p_verify.add_argument("--ak-pub", type=Path, required=True)
    p_verify.add_argument("--quote", type=Path, required=True)
    p_verify.add_argument("--sig", type=Path, required=True)
    p_verify.add_argument("--pcr", type=int, default=16)
    p_verify.add_argument("--nonce", required=True)

    args = parser.parse_args(argv)
    if args.command == "probe":
        report = probe_tpm()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    if args.command == "anchor":
        code, report = anchor_manifest_to_tpm(
            manifest_path=args.manifest,
            pcr=args.pcr,
            ak_ctx=args.ak_ctx,
            nonce_hex=args.nonce,
            out_dir=args.out_dir,
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return code

    code, report = verify_tpm_quote(
        ak_pub=args.ak_pub,
        quote_path=args.quote,
        sig_path=args.sig,
        pcr=args.pcr,
        nonce_hex=args.nonce,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
