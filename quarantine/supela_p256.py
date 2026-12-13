"""Cryptographie ECDSA NIST P-256 (secp256r1) en stdlib Python pure — RFC 6979 & BIP-62 low-S.

Conforme à la discipline épistémique Supela :
- Une signature valide prouve uniquement l'intégrité du payload et la possession de la clé signataire.
- Elle ne valide jamais la vérité factuelle (V=1) ni l'autorité d'une conclusion.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import secrets
from typing import Any, Optional, Tuple

# Paramètres de la courbe NIST P-256 / secp256r1
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_N = P256_N // 2
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

_SPKI_P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


class CryptographicIntegrityError(PermissionError):
    """Levée lors d'une signature absente, altérée, forgée ou d'une substitution de clé."""

    code: str = "CRYPTOGRAPHIC_INTEGRITY_ERROR"

    def __init__(self, message: str, reason: str = "") -> None:
        super().__init__(message)
        self.reason = reason


def canonical_json(obj: Any) -> str:
    """Sérialisation JSON canonique déterministe pour hachage et signature."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def is_on_curve(x: int, y: int) -> bool:
    """Retourne True si le point affine (x, y) appartient à NIST P-256."""
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def _j_double(pt: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    z1_sq = (z1 * z1) % P256_P
    y1_sq = (y1 * y1) % P256_P
    s = (4 * x1 * y1_sq) % P256_P
    m = (3 * (x1 - z1_sq) * (x1 + z1_sq)) % P256_P
    x3 = (m * m - 2 * s) % P256_P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % P256_P
    z3 = (2 * y1 * z1) % P256_P
    return (x3, y3, z3)


def _j_add(p1: Tuple[int, int, int], p2: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % P256_P
    z2_sq = (z2 * z2) % P256_P
    u1 = (x1 * z2_sq) % P256_P
    u2 = (x2 * z1_sq) % P256_P
    s1 = (y1 * z2 * z2_sq) % P256_P
    s2 = (y2 * z1 * z1_sq) % P256_P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _j_double(p1)
    h = (u2 - u1) % P256_P
    r = (s2 - s1) % P256_P
    h_sq = (h * h) % P256_P
    h_cu = (h * h_sq) % P256_P
    v = (u1 * h_sq) % P256_P
    x3 = (r * r - h_cu - 2 * v) % P256_P
    y3 = (r * (v - x3) - s1 * h_cu) % P256_P
    z3 = (h * z1 * z2) % P256_P
    return (x3, y3, z3)


def _j_to_affine(pt: Tuple[int, int, int]) -> Optional[Tuple[int, int]]:
    x, y, z = pt
    if z == 0:
        return None
    z_inv = pow(z, -1, P256_P)
    z_inv2 = (z_inv * z_inv) % P256_P
    z_inv3 = (z_inv2 * z_inv) % P256_P
    return ((x * z_inv2) % P256_P, (y * z_inv3) % P256_P)


def _scalar_mul(k: int, affine_pt: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    k = k % P256_N
    if k == 0:
        return None
    acc = (0, 1, 0)
    addend = (affine_pt[0], affine_pt[1], 1)
    while k:
        if k & 1:
            acc = _j_add(acc, addend)
        addend = _j_double(addend)
        k >>= 1
    return _j_to_affine(acc)


def parse_public_key_sec1_hex(pub_sec1_hex: str) -> Tuple[int, int]:
    """Valide et décode une clé publique SEC1 non compressée (130 caractères hex)."""
    if not isinstance(pub_sec1_hex, str):
        raise ValueError("La clé publique doit être une chaîne hexadécimale.")
    norm = pub_sec1_hex.strip().lower()
    if len(norm) != 130 or not norm.startswith("04"):
        raise ValueError("Clé publique SEC1 P-256 non compressée attendue (65 octets).")
    raw = bytes.fromhex(norm)
    x = int.from_bytes(raw[1:33], "big")
    y = int.from_bytes(raw[33:65], "big")
    if not is_on_curve(x, y):
        raise ValueError("Le point de clé publique n'appartient pas à NIST P-256.")
    return x, y


def fingerprint_from_sec1_hex(pub_sec1_hex: str) -> str:
    """Calcule l'empreinte SHA-256 d'une clé publique SEC1 validée."""
    x, y = parse_public_key_sec1_hex(pub_sec1_hex)
    norm_bytes = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return hashlib.sha256(norm_bytes).hexdigest()


@dataclass(frozen=True)
class P256KeyPair:
    """Paire de clés ECDSA NIST P-256."""

    private_int: int
    public_x: int
    public_y: int

    def public_key_sec1_hex(self) -> str:
        return "04" + self.public_x.to_bytes(32, "big").hex() + self.public_y.to_bytes(32, "big").hex()

    def public_key_pem(self) -> str:
        der = _SPKI_P256_PREFIX + bytes.fromhex(self.public_key_sec1_hex())
        b64 = base64.b64encode(der).decode("ascii")
        lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
        return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"

    def key_fingerprint(self) -> str:
        return fingerprint_from_sec1_hex(self.public_key_sec1_hex())


def keypair_from_private_int(private_int: int) -> P256KeyPair:
    """Dérive une paire P-256 à partir d'un scalaire privé 1 <= d < N."""
    if not isinstance(private_int, int) or isinstance(private_int, bool) or not (1 <= private_int < P256_N):
        raise ValueError("Le scalaire privé P-256 doit satisfaire 1 <= d < N.")
    pt = _scalar_mul(private_int, (P256_GX, P256_GY))
    if pt is None or not is_on_curve(pt[0], pt[1]):
        raise ValueError("Point public dérivé invalide.")
    return P256KeyPair(private_int=private_int, public_x=pt[0], public_y=pt[1])


def generate_p256_keypair() -> P256KeyPair:
    """Génère aléatoirement une paire de clés ECDSA P-256."""
    d = secrets.randbelow(P256_N - 1) + 1
    return keypair_from_private_int(d)


def _rfc6979_generate_k(private_int: int, digest_32b: bytes) -> int:
    if len(digest_32b) != 32:
        raise ValueError("RFC 6979 exige un condensat SHA-256 de 32 octets.")
    q_bytes = private_int.to_bytes(32, "big")
    h1_int = int.from_bytes(digest_32b, "big") % P256_N
    h1_bytes = h1_int.to_bytes(32, "big")

    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + q_bytes + h1_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + q_bytes + h1_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < P256_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest(keypair: P256KeyPair, digest_32b: bytes) -> str:
    """Signe un condensat de 32 octets avec ECDSA P-256 (RFC 6979, low-S) -> base64(r||s)."""
    if not isinstance(digest_32b, (bytes, bytearray)) or len(digest_32b) != 32:
        raise ValueError("ECDSA P-256 exige un condensat de 32 octets.")
    digest = bytes(digest_32b)
    z = int.from_bytes(digest, "big") % P256_N
    k = _rfc6979_generate_k(keypair.private_int, digest)
    pt = _scalar_mul(k, (P256_GX, P256_GY))
    if pt is None:
        raise ValueError("Point à l'infini lors de la signature ECDSA.")
    r = pt[0] % P256_N
    if r == 0:
        raise ValueError("Signature ECDSA invalide (r == 0).")
    s = (pow(k, -1, P256_N) * (z + r * keypair.private_int)) % P256_N
    if s == 0:
        raise ValueError("Signature ECDSA invalide (s == 0).")
    if s > P256_HALF_N:
        s = P256_N - s
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return base64.b64encode(raw_sig).decode("ascii")


def verify_digest(pub_sec1_hex: str, digest_32b: bytes, sig_b64: str) -> bool:
    """Vérifie une signature base64(r||s) low-S ECDSA P-256 sur un condensat de 32 octets."""
    try:
        if not isinstance(digest_32b, (bytes, bytearray)) or len(digest_32b) != 32:
            return False
        if not isinstance(sig_b64, str) or not sig_b64.strip():
            return False
        qx, qy = parse_public_key_sec1_hex(pub_sec1_hex)
        raw = base64.b64decode(sig_b64.strip().encode("ascii"), validate=True)
        if len(raw) != 64:
            return False
        r = int.from_bytes(raw[:32], "big")
        s = int.from_bytes(raw[32:], "big")
        if not (1 <= r < P256_N and 1 <= s <= P256_HALF_N):
            return False
        z = int.from_bytes(bytes(digest_32b), "big") % P256_N
        w = pow(s, -1, P256_N)
        u1 = (z * w) % P256_N
        u2 = (r * w) % P256_N
        p1 = _scalar_mul(u1, (P256_GX, P256_GY))
        p2 = _scalar_mul(u2, (qx, qy))
        if p1 is None and p2 is None:
            return False
        if p1 is None:
            res = p2
        elif p2 is None:
            res = p1
        else:
            res = _j_to_affine(_j_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))
        if res is None:
            return False
        return (res[0] % P256_N) == r
    except Exception:
        return False


def sign_canonical_json(keypair: P256KeyPair, payload: dict[str, Any]) -> str:
    """Signe SHA-256(canonical_json(payload)) avec ECDSA P-256."""
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).digest()
    return sign_digest(keypair, digest)


def verify_canonical_json(pub_sec1_hex: str, payload: dict[str, Any], sig_b64: str) -> bool:
    """Vérifie une signature ECDSA P-256 sur SHA-256(canonical_json(payload))."""
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).digest()
    return verify_digest(pub_sec1_hex, digest, sig_b64)
