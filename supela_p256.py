"""ECDSA NIST P-256 via la bibliothèque `cryptography` — RFC 6979 et BIP-62 low-S.

L'arithmétique de courbe écrite pour ce dépôt est conservée intacte dans
`quarantine/supela_p256.py`. Elle n'est plus le chemin de signature.

Une signature valide prouve uniquement l'intégrité du payload et la possession
de la clé signataire. Elle ne valide jamais la vérité factuelle ni l'autorité
d'une conclusion. Ce module ne constitue pas une certification, ni un module
cryptographique validé FIPS.

`cryptography` >= 42 peut signer de façon déterministe
(`ec.ECDSA(..., deterministic_signing=True)`) lorsque l'OpenSSL embarqué par
la roue est 3.2 ou plus récent. Au premier usage, un vecteur publié RFC 6979
A.2.5 est recalculé. S'il correspond, ce chemin est retenu, puis `s` est
réduit à sa forme low-S comme auparavant. Sinon, seul le calcul du nonce `k`
reprend `_rfc6979_generate_k` du fichier en quarantaine ; la multiplication
du point reste dans `cryptography`. Le motif est alors dans
`cryptography_runtime()`.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import secrets
import sys
from typing import Any, Callable, Optional, Tuple

from cryptography.hazmat.backends.openssl import backend as _openssl_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
import cryptography

# Paramètres publics NIST P-256 / secp256r1 (FIPS 186-4 D.1.2.3). Ce ne sont pas
# l'arithmétique de courbe : les opérations passent par `cryptography`.
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_N = P256_N // 2
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

_SPKI_P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

# RFC 6979 A.2.5 — ECDSA, NIST P-256, SHA-256, message « sample ».
_RFC6979_D = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
_RFC6979_R = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716

_BACKEND: Optional[str] = None
_QUARANTINE_K: Optional[Callable[[int, bytes], int]] = None


class CryptographicIntegrityError(PermissionError):
    """Levée lors d'une signature absente, altérée, forgée ou d'une substitution de clé."""

    code: str = "CRYPTOGRAPHIC_INTEGRITY_ERROR"

    def __init__(self, message: str, reason: str = "") -> None:
        super().__init__(message)
        self.reason = reason


def canonical_json(obj: Any) -> str:
    """Sérialisation JSON canonique déterministe pour hachage et signature."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def cryptography_runtime() -> dict[str, str]:
    """Décrit le chemin de signature réellement retenu dans cet interpréteur."""
    _ensure_backend()
    assert _BACKEND is not None
    return {
        "library": "cryptography",
        "library_version": cryptography.__version__,
        "openssl": _openssl_backend.openssl_version_text(),
        "signing_backend": _BACKEND,
        "nonce_fallback": "quarantine/supela_p256.py:_rfc6979_generate_k",
    }


def is_on_curve(x: int, y: int) -> bool:
    """Retourne True si le point affine (x, y) appartient à NIST P-256."""
    if isinstance(x, bool) or isinstance(y, bool):
        return False
    if not isinstance(x, int) or not isinstance(y, int):
        return False
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    try:
        ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    except Exception:
        return False
    return True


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
    key = ec.derive_private_key(private_int, ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    if not is_on_curve(numbers.x, numbers.y):
        raise ValueError("Point public dérivé invalide.")
    return P256KeyPair(private_int=private_int, public_x=numbers.x, public_y=numbers.y)


def generate_p256_keypair() -> P256KeyPair:
    """Génère aléatoirement une paire de clés ECDSA P-256."""
    d = secrets.randbelow(P256_N - 1) + 1
    return keypair_from_private_int(d)


def _low_s(s: int) -> int:
    if s > P256_HALF_N:
        return P256_N - s
    return s


def _validate_digest(digest_32b: bytes) -> bytes:
    if not isinstance(digest_32b, (bytes, bytearray)) or len(digest_32b) != 32:
        raise ValueError("ECDSA P-256 exige un condensat de 32 octets.")
    return bytes(digest_32b)


def _deterministic_algorithm() -> ec.ECDSA:
    return ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True)


def _ensure_backend() -> None:
    global _BACKEND
    if _BACKEND is not None:
        return
    digest = hashlib.sha256(b"sample").digest()
    try:
        key = ec.derive_private_key(_RFC6979_D, ec.SECP256R1())
        der = key.sign(digest, _deterministic_algorithm())
        r, s = decode_dss_signature(der)
        if r == _RFC6979_R and 1 <= s < P256_N:
            _BACKEND = "cryptography-deterministic"
            return
    except Exception:
        pass
    _BACKEND = "rfc6979-nonce"


def _quarantine_k(private_int: int, digest_32b: bytes) -> int:
    global _QUARANTINE_K
    if _QUARANTINE_K is None:
        from pathlib import Path

        path = Path(__file__).resolve().parent / "quarantine" / "supela_p256.py"
        spec = importlib.util.spec_from_file_location("supela_p256_stdlib_quarantine", path)
        if spec is None or spec.loader is None:
            raise RuntimeError("NONCE_RFC6979_INDISPONIBLE")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        _QUARANTINE_K = module._rfc6979_generate_k
    return _QUARANTINE_K(private_int, digest_32b)


def _rs_from_k(private_int: int, digest: bytes, k: int) -> Tuple[int, int]:
    """ECDSA (r, s) pour un nonce déjà choisi. Le point kG vient de `cryptography`."""
    z = int.from_bytes(digest, "big") % P256_N
    point = ec.derive_private_key(k, ec.SECP256R1()).public_key().public_numbers()
    r = point.x % P256_N
    if r == 0:
        raise ValueError("Signature ECDSA invalide (r == 0).")
    s = (pow(k, -1, P256_N) * (z + r * private_int)) % P256_N
    if s == 0:
        raise ValueError("Signature ECDSA invalide (s == 0).")
    return r, s


def _sign_digest_with_rfc6979_nonce(keypair: P256KeyPair, digest_32b: bytes) -> str:
    """Chemin de repli : nonce RFC 6979 de la quarantaine, courbe via `cryptography`."""
    digest = _validate_digest(digest_32b)
    r, s = _rs_from_k(keypair.private_int, digest, _quarantine_k(keypair.private_int, digest))
    return _encode_low_s(r, s)


def _encode_low_s(r: int, s: int) -> str:
    s = _low_s(s)
    if r == 0 or s == 0:
        raise ValueError("Signature ECDSA invalide (r == 0 ou s == 0).")
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return base64.b64encode(raw_sig).decode("ascii")


def sign_digest(keypair: P256KeyPair, digest_32b: bytes) -> str:
    """Signe un condensat de 32 octets avec ECDSA P-256 (RFC 6979, low-S) -> base64(r||s)."""
    digest = _validate_digest(digest_32b)
    _ensure_backend()
    if _BACKEND == "cryptography-deterministic":
        key = ec.derive_private_key(keypair.private_int, ec.SECP256R1())
        der = key.sign(digest, _deterministic_algorithm())
        r, s = decode_dss_signature(der)
        return _encode_low_s(r, s)
    return _sign_digest_with_rfc6979_nonce(keypair, digest)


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
        public_key = ec.EllipticCurvePublicNumbers(qx, qy, ec.SECP256R1()).public_key()
        public_key.verify(
            encode_dss_signature(r, s),
            bytes(digest_32b),
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
        return True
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
