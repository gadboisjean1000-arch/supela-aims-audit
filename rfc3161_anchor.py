"""Ancrage et vérification d'horodatage RFC 3161 (100% Python stdlib, 0$ PMU) pour supela_aims_audit."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = ROOT / "MANIFEST_AIMS.sha256.json"
DEFAULT_TSQ_PATH = ROOT / "TIMESTAMP_RFC3161.tsq"
DEFAULT_TSR_PATH = ROOT / "TIMESTAMP_RFC3161.tsr"
DEFAULT_RECEIPT_PATH = ROOT / "TIMESTAMP_RFC3161.json"

DEFAULT_PRIMARY_TSA = "https://freetsa.org/tsr"
DEFAULT_FALLBACK_TSA = "http://timestamp.digicert.com"

_SHA256_OID_BYTES = bytes.fromhex("608648016503040201")          # 2.16.840.1.101.3.4.2.1
_ID_SIGNED_DATA_OID = bytes.fromhex("2a864886f70d010702")        # 1.2.840.113549.1.7.2
_ID_CT_TSTINFO_OID = bytes.fromhex("2a864886f70d0109100104")      # 1.2.840.113549.1.9.16.1.4
_DEFAULT_POLICY_OID = bytes.fromhex("2b0601040182e21e01")         # 1.3.6.1.4.1.41450.1 (synthétique/mock)


def _is_sha256_hex(value: str) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _der_encode_len(length: int) -> bytes:
    if length < 0:
        raise ValueError("DER length cannot be negative")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_encode_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_encode_len(len(body)) + body


def _der_read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("DER_TRUNCATED_TAG")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("DER_TRUNCATED_LEN")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        num_octets = first & 0x7F
        if num_octets == 0 or offset + num_octets > len(data):
            raise ValueError("DER_INVALID_LEN")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets
    if offset + length > len(data):
        raise ValueError("DER_TRUNCATED_BODY")
    body = data[offset : offset + length]
    return tag, body, offset + length


def _encode_der_nonneg_int(value: int) -> bytes:
    if value < 0:
        raise ValueError("Expected non-negative integer")
    raw = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return _der_encode_tlv(0x02, raw)


def build_timestamp_req_der(
    sha256_hex: str,
    *,
    nonce: Optional[int] = None,
    cert_req: bool = True,
) -> Tuple[bytes, int]:
    """Construit une requête DER RFC 3161 TimeStampReq (SHA-256 + nonce + certReq)."""
    if not _is_sha256_hex(sha256_hex):
        raise ValueError("sha256_hex must be 64 lowercase hex characters")
    chosen_nonce = nonce if nonce is not None else (secrets.randbelow((1 << 62) - 1) + 1)
    if chosen_nonce < 0:
        raise ValueError("nonce must be non-negative")

    ver = _der_encode_tlv(0x02, b"\x01")
    alg_id = _der_encode_tlv(
        0x30,
        _der_encode_tlv(0x06, _SHA256_OID_BYTES) + _der_encode_tlv(0x05, b""),
    )
    msg_imprint = _der_encode_tlv(
        0x30,
        alg_id + _der_encode_tlv(0x04, bytes.fromhex(sha256_hex)),
    )
    body = ver + msg_imprint + _encode_der_nonneg_int(chosen_nonce)
    if cert_req:
        body += _der_encode_tlv(0x01, b"\xff")
    return _der_encode_tlv(0x30, body), chosen_nonce


def build_mock_timestamp_resp_der(
    *,
    sha256_hex: str,
    nonce: Optional[int] = None,
    serial_number: int = 1,
    gen_time_utc: str = "20261201164000Z",
    pki_status: int = 0,
    include_accuracy: bool = False,
) -> bytes:
    """Construit une TimeStampResp DER synthétique uniquement pour les tests unitaires offline."""
    status_info = _der_encode_tlv(0x30, _der_encode_tlv(0x02, bytes([pki_status])))
    if pki_status not in (0, 1):
        return _der_encode_tlv(0x30, status_info)
    if not _is_sha256_hex(sha256_hex):
        raise ValueError("sha256_hex must be 64 lowercase hex characters")

    alg_id = _der_encode_tlv(
        0x30,
        _der_encode_tlv(0x06, _SHA256_OID_BYTES) + _der_encode_tlv(0x05, b""),
    )
    msg_imprint = _der_encode_tlv(
        0x30,
        alg_id + _der_encode_tlv(0x04, bytes.fromhex(sha256_hex)),
    )
    tst_body = (
        _der_encode_tlv(0x02, b"\x01")
        + _der_encode_tlv(0x06, _DEFAULT_POLICY_OID)
        + msg_imprint
        + _encode_der_nonneg_int(serial_number)
        + _der_encode_tlv(0x18, gen_time_utc.encode("ascii"))
    )
    if include_accuracy:
        tst_body += _der_encode_tlv(0x30, _der_encode_tlv(0x02, b"\x01"))
    if nonce is not None:
        tst_body += _encode_der_nonneg_int(nonce)
    tstinfo_der = _der_encode_tlv(0x30, tst_body)

    encap_content = _der_encode_tlv(
        0x30,
        _der_encode_tlv(0x06, _ID_CT_TSTINFO_OID)
        + _der_encode_tlv(0xA0, _der_encode_tlv(0x04, tstinfo_der)),
    )
    digest_algs = _der_encode_tlv(0x31, alg_id)
    signer_infos = _der_encode_tlv(0x31, b"")
    signed_data = _der_encode_tlv(
        0x30,
        _der_encode_tlv(0x02, b"\x03") + digest_algs + encap_content + signer_infos,
    )
    content_info = _der_encode_tlv(
        0x30,
        _der_encode_tlv(0x06, _ID_SIGNED_DATA_OID) + _der_encode_tlv(0xA0, signed_data),
    )
    return _der_encode_tlv(0x30, status_info + content_info)


def _parse_tstinfo_der(tstinfo_der: bytes) -> Dict[str, Any]:
    top_t, tst_body, end_p = _der_read_tlv(tstinfo_der, 0)
    if top_t != 0x30 or end_p != len(tstinfo_der):
        raise ValueError("TSTINFO_NOT_SEQUENCE")

    pos = 0
    ver_t, ver_b, pos = _der_read_tlv(tst_body, pos)
    if ver_t != 0x02 or int.from_bytes(ver_b, "big") != 1:
        raise ValueError("TSTINFO_INVALID_VERSION")

    pol_t, _pol_b, pos = _der_read_tlv(tst_body, pos)
    if pol_t != 0x06:
        raise ValueError("TSTINFO_MISSING_POLICY_OID")

    mi_t, mi_body, pos = _der_read_tlv(tst_body, pos)
    if mi_t != 0x30:
        raise ValueError("TSTINFO_MISSING_MESSAGE_IMPRINT")
    mi_pos = 0
    alg_t, alg_body, mi_pos = _der_read_tlv(mi_body, mi_pos)
    if alg_t != 0x30:
        raise ValueError("TSTINFO_INVALID_ALGID")
    oid_t, oid_b, alg_pos = _der_read_tlv(alg_body, 0)
    if oid_t != 0x06 or oid_b != _SHA256_OID_BYTES:
        raise ValueError("TSTINFO_UNSUPPORTED_HASH_OID")
    if alg_pos < len(alg_body):
        param_t, _param_b, alg_pos = _der_read_tlv(alg_body, alg_pos)
        if param_t != 0x05 or alg_pos != len(alg_body):
            raise ValueError("TSTINFO_INVALID_HASH_PARAMS")

    hash_t, hash_b, mi_pos = _der_read_tlv(mi_body, mi_pos)
    if hash_t != 0x04 or len(hash_b) != 32 or mi_pos != len(mi_body):
        raise ValueError("TSTINFO_INVALID_IMPRINT_OCTETS")

    ser_t, ser_b, pos = _der_read_tlv(tst_body, pos)
    if ser_t != 0x02:
        raise ValueError("TSTINFO_MISSING_SERIAL")
    serial_number = int.from_bytes(ser_b, "big")

    gt_t, gt_b, pos = _der_read_tlv(tst_body, pos)
    if gt_t != 0x18:
        raise ValueError("TSTINFO_MISSING_GENTIME")
    gen_time_utc = gt_b.decode("ascii")

    parsed_nonce: Optional[int] = None
    while pos < len(tst_body):
        opt_t, opt_b, pos = _der_read_tlv(tst_body, pos)
        if opt_t in (0x30, 0x01):  # accuracy or ordering
            continue
        if opt_t == 0x02 and parsed_nonce is None:
            parsed_nonce = int.from_bytes(opt_b, "big")
            continue
        break

    return {
        "serial_number": serial_number,
        "gen_time_utc": gen_time_utc,
        "imprint_hex": hash_b.hex(),
        "nonce": parsed_nonce,
    }


def parse_and_verify_timestamp_resp_der(
    resp_der: bytes,
    *,
    expected_sha256_hex: str,
    expected_nonce: Optional[int] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Analyse une réponse DER RFC 3161 et vérifie pkiStatus, imprint SHA-256 et nonce."""
    try:
        top_t, top_b, end_p = _der_read_tlv(resp_der, 0)
        if top_t != 0x30 or end_p != len(resp_der):
            return False, {"error": "RESP_NOT_SEQUENCE"}

        pos = 0
        st_t, st_b, pos = _der_read_tlv(top_b, pos)
        if st_t != 0x30:
            return False, {"error": "RESP_MISSING_PKISTATUSINFO"}
        s_t, s_b, _ = _der_read_tlv(st_b, 0)
        if s_t != 0x02:
            return False, {"error": "RESP_MISSING_PKISTATUS"}
        pki_status = int.from_bytes(s_b, "big")
        if pki_status not in (0, 1):
            return False, {"error": f"RFC3161_TSA_STATUS_REJECTED:{pki_status}", "pki_status": pki_status}
        if pos >= len(top_b):
            return False, {"error": "RESP_MISSING_TIMESTAMP_TOKEN"}

        ci_t, ci_b, _ = _der_read_tlv(top_b, pos)
        if ci_t != 0x30:
            return False, {"error": "CMS_CONTENTINFO_NOT_SEQUENCE"}
        ci_pos = 0
        ct_t, ct_oid, ci_pos = _der_read_tlv(ci_b, ci_pos)
        if ct_t != 0x06 or ct_oid != _ID_SIGNED_DATA_OID:
            return False, {"error": "CMS_NOT_SIGNED_DATA"}
        sd_wrap_t, sd_wrap_b, _ = _der_read_tlv(ci_b, ci_pos)
        if sd_wrap_t != 0xA0:
            return False, {"error": "CMS_MISSING_EXPLICIT_SIGNED_DATA"}
        sd_t, sd_b, _ = _der_read_tlv(sd_wrap_b, 0)
        if sd_t != 0x30:
            return False, {"error": "CMS_SIGNED_DATA_NOT_SEQUENCE"}

        sd_pos = 0
        _ver_t, _ver_b, sd_pos = _der_read_tlv(sd_b, sd_pos)
        _da_t, _da_b, sd_pos = _der_read_tlv(sd_b, sd_pos)
        ec_t, ec_b, _ = _der_read_tlv(sd_b, sd_pos)
        if ec_t != 0x30:
            return False, {"error": "CMS_MISSING_ENCAP_CONTENT"}

        ec_pos = 0
        ec_oid_t, ec_oid, ec_pos = _der_read_tlv(ec_b, ec_pos)
        if ec_oid_t != 0x06 or ec_oid != _ID_CT_TSTINFO_OID:
            return False, {"error": "CMS_ENCAP_NOT_TSTINFO"}
        ec_wrap_t, ec_wrap_b, _ = _der_read_tlv(ec_b, ec_pos)
        if ec_wrap_t != 0xA0:
            return False, {"error": "CMS_ENCAP_MISSING_EXPLICIT_CONTENT"}
        oct_t, tstinfo_der, _ = _der_read_tlv(ec_wrap_b, 0)
        if oct_t != 0x04:
            return False, {"error": "CMS_TSTINFO_NOT_OCTET_STRING"}

        tst = _parse_tstinfo_der(tstinfo_der)
        if tst["imprint_hex"] != expected_sha256_hex:
            return False, {
                "error": "RFC3161_IMPRINT_MISMATCH",
                "expected": expected_sha256_hex,
                "actual": tst["imprint_hex"],
            }
        if expected_nonce is not None and tst["nonce"] != expected_nonce:
            return False, {
                "error": "RFC3161_NONCE_MISMATCH",
                "expected": expected_nonce,
                "actual": tst["nonce"],
            }

        return True, {
            "pki_status": pki_status,
            "serial_number": tst["serial_number"],
            "gen_time_utc": tst["gen_time_utc"],
            "imprint_hex": tst["imprint_hex"],
            "nonce": tst["nonce"],
            "tstinfo_der_b64": base64.b64encode(tstinfo_der).decode("ascii"),
            "response_sha256": hashlib.sha256(resp_der).hexdigest(),
            "cms_signature_verified": False,
            "verification_scope": "RFC3161_IMPRINT_AND_NONCE_VERIFIED_CMS_CHAIN_OFFLINE_UNCHECKED",
        }
    except Exception as exc:
        return False, {"error": f"RFC3161_RESP_PARSE_ERROR:{exc}"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        raise ValueError(f"RFC3161_REDIRECT_FORBIDDEN:{code}:{newurl}")


def _publish_generation(items: List[Tuple[Path, bytes]]) -> None:
    """Écrit une génération complète en fichiers temporaires, puis la publie.

    Un arrêt entre deux remplacements laisse un jeu incohérent. Le rétablissement
    est de relancer ``python rfc3161_anchor.py anchor`` : rien n'est réparé à la main.
    """
    staged: List[Tuple[Path, Path]] = []
    for path, data in items:
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_bytes(data)
        staged.append((temporary, path))
    for temporary, path in staged:
        os.replace(temporary, path)


def anchor_manifest(
    *,
    manifest_path: Path = MANIFEST_PATH,
    tsq_path: Path = DEFAULT_TSQ_PATH,
    tsr_path: Path = DEFAULT_TSR_PATH,
    receipt_path: Path = DEFAULT_RECEIPT_PATH,
    tsa_urls: Optional[List[str]] = None,
    timeout_s: float = 15.0,
) -> Dict[str, Any]:
    """Envoie le bundle_sha256 du manifeste vers un TSA RFC 3161 et enregistre le reçu vérifié."""
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest missing: {manifest_path}")

    manifest_bytes = manifest_path.read_bytes()
    manifest_file_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    bundle_sha256 = str(manifest["bundle_sha256"])

    req_der, nonce = build_timestamp_req_der(bundle_sha256, cert_req=True)
    candidates = tsa_urls or [DEFAULT_PRIMARY_TSA, DEFAULT_FALLBACK_TSA]
    opener = urllib.request.build_opener(_NoRedirectHandler())

    errors: List[str] = []
    chosen_url: Optional[str] = None
    resp_der: Optional[bytes] = None
    verified_info: Optional[Dict[str, Any]] = None

    for url in candidates:
        http_req = urllib.request.Request(
            url=url,
            data=req_der,
            method="POST",
            headers={
                "Content-Type": "application/timestamp-query",
                "Accept": "application/timestamp-reply",
                "User-Agent": f"supela-aims-audit-rfc3161/{manifest.get('version') or 'unknown'}",
            },
        )
        try:
            with opener.open(http_req, timeout=timeout_s) as resp:
                if resp.status != 200:
                    errors.append(f"{url}: HTTP {resp.status}")
                    continue
                candidate_der = resp.read()
        except Exception as exc:
            errors.append(f"{url}: {exc}")
            continue

        ok, info = parse_and_verify_timestamp_resp_der(
            candidate_der,
            expected_sha256_hex=bundle_sha256,
            expected_nonce=nonce,
        )
        if not ok:
            errors.append(f"{url}: {info.get('error', 'INVALID_RESPONSE')}")
            continue

        chosen_url = url
        resp_der = candidate_der
        verified_info = info
        break

    if chosen_url is None or resp_der is None or verified_info is None:
        raise RuntimeError("RFC3161_ALL_TSA_FAILED: " + "; ".join(errors))

    current_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if str(current_manifest.get("bundle_sha256")) != bundle_sha256:
        raise RuntimeError("RFC3161_MANIFEST_CHANGED_DURING_ANCHOR")

    receipt: Dict[str, Any] = {
        "schema": "supela-rfc3161-anchor/1.0",
        "manifest_id": manifest.get("manifest_id"),
        "version": manifest.get("version"),
        "target_field": "bundle_sha256",
        "target_sha256": bundle_sha256,
        "manifest_file_sha256": manifest_file_sha256,
        "tsa_url": chosen_url,
        "attempted_tsa_urls": candidates,
        "nonce": nonce,
        "pki_status": verified_info["pki_status"],
        "serial_number": verified_info["serial_number"],
        "gen_time_utc": verified_info["gen_time_utc"],
        "imprint_hex": verified_info["imprint_hex"],
        "request_file": tsq_path.name,
        "request_sha256": hashlib.sha256(req_der).hexdigest(),
        "token_file": tsr_path.name,
        "response_sha256": verified_info["response_sha256"],
        "tstinfo_der_b64": verified_info["tstinfo_der_b64"],
        "cms_signature_verified": verified_info["cms_signature_verified"],
        "verification_scope": verified_info["verification_scope"],
        "anchored_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    receipt_text = json.dumps(receipt, indent=2, ensure_ascii=False) + "\n"
    _publish_generation(
        [
            (tsq_path, req_der),
            (tsr_path, resp_der),
            (receipt_path, receipt_text.encode("utf-8")),
        ]
    )
    return receipt


def verify_anchor(
    *,
    manifest_path: Path = MANIFEST_PATH,
    tsr_path: Path = DEFAULT_TSR_PATH,
    receipt_path: Path = DEFAULT_RECEIPT_PATH,
) -> Tuple[bool, Dict[str, Any]]:
    """Vérifie hors ligne la cohérence entre MANIFEST_AIMS.sha256.json, TIMESTAMP_RFC3161.json et .tsr."""
    if not manifest_path.is_file() or not tsr_path.is_file() or not receipt_path.is_file():
        return False, {"error": "RFC3161_ARTIFACT_MISSING"}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    resp_der = tsr_path.read_bytes()

    expected_bundle = str(manifest.get("bundle_sha256"))
    if receipt.get("target_sha256") != expected_bundle:
        return False, {"error": "RFC3161_RECEIPT_BUNDLE_MISMATCH"}

    ok, info = parse_and_verify_timestamp_resp_der(
        resp_der,
        expected_sha256_hex=expected_bundle,
        expected_nonce=receipt.get("nonce"),
    )
    if not ok:
        return False, info

    if info["response_sha256"] != receipt.get("response_sha256"):
        return False, {"error": "RFC3161_RESPONSE_SHA256_MISMATCH"}

    return True, {
        "status": "RFC3161_TOKEN_VERIFIED",
        "tsa_url": receipt.get("tsa_url"),
        "target_sha256": expected_bundle,
        "serial_number": info["serial_number"],
        "gen_time_utc": info["gen_time_utc"],
        "cms_signature_verified": info["cms_signature_verified"],
        "verification_scope": info["verification_scope"],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Ancrage et vérification RFC 3161 pour supela_aims_audit.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_anchor = sub.add_parser("anchor", help="Horodater bundle_sha256 via un TSA RFC 3161 public")
    p_anchor.add_argument("--tsa-url", default=DEFAULT_PRIMARY_TSA, help="URL primaire du TSA RFC 3161")
    p_anchor.add_argument("--fallback-url", default=DEFAULT_FALLBACK_TSA, help="URL de secours du TSA RFC 3161")
    p_anchor.add_argument("--timeout", type=float, default=15.0, help="Timeout HTTP en secondes")

    sub.add_parser("verify", help="Vérifier hors ligne TIMESTAMP_RFC3161.tsr et TIMESTAMP_RFC3161.json")

    args = parser.parse_args(argv)
    if args.command == "anchor":
        urls = [args.tsa_url]
        if args.fallback_url and args.fallback_url != args.tsa_url:
            urls.append(args.fallback_url)
        receipt = anchor_manifest(tsa_urls=urls, timeout_s=args.timeout)
        print(json.dumps(receipt, indent=2, ensure_ascii=False))
        return 0

    ok, detail = verify_anchor()
    print(json.dumps(detail, indent=2, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
