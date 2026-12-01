"""PKI 3 niveaux ECDSA NIST P-256 (ROOT -> RUNTIME -> EPHEMERAL), CRL anti-rollback et preuves signées."""
from __future__ import annotations

import copy
from dataclasses import dataclass
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from supela_p256 import (
    P256KeyPair,
    fingerprint_from_sec1_hex,
    sign_canonical_json,
    verify_canonical_json,
)


class PKIValidationError(PermissionError):
    """Erreur fail-closed de validation PKI, CRL ou enveloppe de preuve signée."""

    code: str = "PKI_VALIDATION_ERROR"

    def __init__(self, message: str, reason: str = "") -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class P256Certificate:
    """Certificat ECDSA P-256 (tiers ROOT, RUNTIME ou EPHEMERAL)."""

    cert_id: str
    tier: str
    subject_id: str
    subject_role: str
    issuer_cert_id: str
    public_key_sec1_hex: str
    key_fingerprint: str
    not_before_ts: float
    not_after_ts: float
    allowed_scopes: Tuple[str, ...]
    signature_b64: str = ""

    def signable_dict(self) -> Dict[str, Any]:
        return {
            "cert_id": self.cert_id,
            "tier": self.tier,
            "subject_id": self.subject_id,
            "subject_role": self.subject_role,
            "issuer_cert_id": self.issuer_cert_id,
            "public_key_sec1_hex": self.public_key_sec1_hex,
            "key_fingerprint": self.key_fingerprint,
            "not_before_ts": float(self.not_before_ts),
            "not_after_ts": float(self.not_after_ts),
            "allowed_scopes": list(self.allowed_scopes),
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.signable_dict()
        data["signature_b64"] = self.signature_b64
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> P256Certificate:
        try:
            return cls(
                cert_id=str(data["cert_id"]),
                tier=str(data["tier"]),
                subject_id=str(data["subject_id"]),
                subject_role=str(data["subject_role"]),
                issuer_cert_id=str(data["issuer_cert_id"]),
                public_key_sec1_hex=str(data["public_key_sec1_hex"]).strip().lower(),
                key_fingerprint=str(data["key_fingerprint"]).strip().lower(),
                not_before_ts=float(data["not_before_ts"]),
                not_after_ts=float(data["not_after_ts"]),
                allowed_scopes=tuple(str(s) for s in data["allowed_scopes"]),
                signature_b64=str(data.get("signature_b64") or ""),
            )
        except Exception as exc:
            raise PKIValidationError(f"Certificat mal formé : {exc}", reason="MALFORMED_CHAIN") from exc


@dataclass(frozen=True)
class SignedRevocationList:
    """Liste de révocation signée par la racine ROOT avec numéro de séquence monotone anti-rollback."""

    crl_seq: int
    issuer_cert_id: str
    revoked_cert_ids: Tuple[str, ...]
    issued_at_ts: float
    signature_b64: str = ""

    def signable_dict(self) -> Dict[str, Any]:
        return {
            "crl_seq": int(self.crl_seq),
            "issuer_cert_id": self.issuer_cert_id,
            "revoked_cert_ids": sorted(set(self.revoked_cert_ids)),
            "issued_at_ts": float(self.issued_at_ts),
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.signable_dict()
        data["signature_b64"] = self.signature_b64
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SignedRevocationList:
        try:
            return cls(
                crl_seq=int(data["crl_seq"]),
                issuer_cert_id=str(data["issuer_cert_id"]),
                revoked_cert_ids=tuple(str(cid) for cid in data["revoked_cert_ids"]),
                issued_at_ts=float(data["issued_at_ts"]),
                signature_b64=str(data.get("signature_b64") or ""),
            )
        except Exception as exc:
            raise PKIValidationError(f"CRL mal formée : {exc}", reason="CRL_INVALID_SIGNATURE") from exc


@dataclass(frozen=True)
class SignedProofEnvelope:
    """Enveloppe de preuve signée bout-en-bout avec chaîne de certificats complète."""

    proof_payload: Dict[str, Any]
    signer_cert_id: str
    cert_chain: Tuple[Dict[str, Any], ...]
    signature_b64: str = ""

    def signable_dict(self) -> Dict[str, Any]:
        return {
            "proof_payload": copy.deepcopy(self.proof_payload),
            "signer_cert_id": self.signer_cert_id,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proof_payload": copy.deepcopy(self.proof_payload),
            "signer_cert_id": self.signer_cert_id,
            "cert_chain": [copy.deepcopy(c) for c in self.cert_chain],
            "signature_b64": self.signature_b64,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SignedProofEnvelope:
        if not isinstance(data, dict):
            raise PKIValidationError("Enveloppe de preuve invalide.", reason="MALFORMED_CHAIN")
        payload = data.get("proof_payload")
        chain = data.get("cert_chain")
        signer_cert_id = data.get("signer_cert_id")
        if not isinstance(payload, dict) or not isinstance(chain, list) or not isinstance(signer_cert_id, str):
            raise PKIValidationError("Champs requis manquants dans SignedProofEnvelope.", reason="MALFORMED_CHAIN")
        return cls(
            proof_payload=copy.deepcopy(payload),
            signer_cert_id=signer_cert_id,
            cert_chain=tuple(copy.deepcopy(c) for c in chain),
            signature_b64=str(data.get("signature_b64") or ""),
        )


def issue_certificate(
    *,
    issuer_keypair: P256KeyPair,
    issuer_cert_id: str,
    cert_id: str,
    tier: str,
    subject_id: str,
    subject_role: str,
    subject_keypair: P256KeyPair,
    not_before_ts: float,
    not_after_ts: float,
    allowed_scopes: Iterable[str],
) -> P256Certificate:
    """Émet et signe un certificat P-256 (ROOT, RUNTIME ou EPHEMERAL)."""
    if tier not in ("ROOT", "RUNTIME", "EPHEMERAL"):
        raise ValueError(f"Tier PKI invalide : {tier}")
    draft = P256Certificate(
        cert_id=cert_id,
        tier=tier,
        subject_id=subject_id,
        subject_role=subject_role,
        issuer_cert_id=issuer_cert_id,
        public_key_sec1_hex=subject_keypair.public_key_sec1_hex(),
        key_fingerprint=subject_keypair.key_fingerprint(),
        not_before_ts=float(not_before_ts),
        not_after_ts=float(not_after_ts),
        allowed_scopes=tuple(str(s) for s in allowed_scopes),
        signature_b64="",
    )
    sig = sign_canonical_json(issuer_keypair, draft.signable_dict())
    return P256Certificate(**{**draft.to_dict(), "allowed_scopes": draft.allowed_scopes, "signature_b64": sig})


def issue_crl(
    *,
    root_keypair: P256KeyPair,
    root_cert_id: str,
    crl_seq: int,
    revoked_cert_ids: Iterable[str],
    issued_at_ts: float,
) -> SignedRevocationList:
    """Émet et signe une liste de révocation (CRL) anti-rollback."""
    draft = SignedRevocationList(
        crl_seq=int(crl_seq),
        issuer_cert_id=root_cert_id,
        revoked_cert_ids=tuple(sorted(set(str(c) for c in revoked_cert_ids))),
        issued_at_ts=float(issued_at_ts),
        signature_b64="",
    )
    sig = sign_canonical_json(root_keypair, draft.signable_dict())
    return SignedRevocationList(
        crl_seq=draft.crl_seq,
        issuer_cert_id=draft.issuer_cert_id,
        revoked_cert_ids=draft.revoked_cert_ids,
        issued_at_ts=draft.issued_at_ts,
        signature_b64=sig,
    )


def sign_proof_envelope(
    *,
    signer_keypair: P256KeyPair,
    signer_cert: P256Certificate,
    cert_chain: Sequence[P256Certificate],
    proof_payload: Dict[str, Any],
) -> SignedProofEnvelope:
    """Signe une enveloppe de preuve avec la clé du certificat feuille."""
    draft = SignedProofEnvelope(
        proof_payload=copy.deepcopy(proof_payload),
        signer_cert_id=signer_cert.cert_id,
        cert_chain=tuple(c.to_dict() for c in cert_chain),
        signature_b64="",
    )
    sig = sign_canonical_json(signer_keypair, draft.signable_dict())
    return SignedProofEnvelope(
        proof_payload=draft.proof_payload,
        signer_cert_id=draft.signer_cert_id,
        cert_chain=draft.cert_chain,
        signature_b64=sig,
    )


def sign_governance_approval(
    *,
    human_keypair: P256KeyPair,
    human_cert: P256Certificate,
    approval_record: Dict[str, Any],
    signed_at_utc: str,
) -> Dict[str, Any]:
    """Signe un enregistrement GOVERNANCE_APPROVAL_RECORD avec un certificat humain."""
    rec = copy.deepcopy(approval_record)
    rec["human_cert_id"] = human_cert.cert_id
    rec["signed_at_utc"] = signed_at_utc
    rec["status"] = "HUMAN_SIGNED"
    rec["human_signature_b64"] = None
    rec["human_signature_b64"] = sign_canonical_json(human_keypair, rec)
    return rec


def _authority_to_int(raw: Any) -> int:
    mapping = {"AUCUNE": 0, "DECLAREE": 1, "OBSERVEE": 2, "TESTEE": 3, "RATIFIEE": 4}
    if isinstance(raw, str):
        key = raw.strip().upper()
        if key in mapping:
            return mapping[key]
    return int(raw)


class PKIVerifier:
    """Vérificateur PKI 3 niveaux, CRL anti-rollback et exclusion dure des IA."""

    def __init__(self, root_cert: P256Certificate, clock: Callable[[], float] = time.time) -> None:
        self._lock = threading.RLock()
        self._clock = clock
        self._revoked_cert_ids: Set[str] = set()
        self._last_crl_seq: int = 0

        if root_cert.tier != "ROOT" or root_cert.issuer_cert_id != root_cert.cert_id:
            raise PKIValidationError("Certificat racine ROOT invalide.", reason="UNTRUSTED_ROOT")
        try:
            fp = fingerprint_from_sec1_hex(root_cert.public_key_sec1_hex)
        except Exception as exc:
            raise PKIValidationError(f"Clé racine invalide : {exc}", reason="UNTRUSTED_ROOT") from exc
        if fp != root_cert.key_fingerprint:
            raise PKIValidationError("Empreinte racine incohérente.", reason="UNTRUSTED_ROOT")
        if not verify_canonical_json(root_cert.public_key_sec1_hex, root_cert.signable_dict(), root_cert.signature_b64):
            raise PKIValidationError("Auto-signature racine invalide.", reason="UNTRUSTED_ROOT")
        self.root_cert = root_cert

    @property
    def last_crl_seq(self) -> int:
        with self._lock:
            return self._last_crl_seq

    @property
    def revoked_cert_ids(self) -> Set[str]:
        with self._lock:
            return set(self._revoked_cert_ids)

    def apply_crl(self, crl: SignedRevocationList) -> Set[str]:
        """Vérifie la CRL signée par ROOT et applique la politique stricte anti-rollback."""
        with self._lock:
            if crl.issuer_cert_id != self.root_cert.cert_id:
                raise PKIValidationError(
                    f"Émetteur CRL inattendu : {crl.issuer_cert_id}",
                    reason="CRL_INVALID_SIGNATURE",
                )
            if not verify_canonical_json(
                self.root_cert.public_key_sec1_hex, crl.signable_dict(), crl.signature_b64
            ):
                raise PKIValidationError("Signature CRL invalide.", reason="CRL_INVALID_SIGNATURE")
            if crl.crl_seq <= self._last_crl_seq:
                raise PKIValidationError(
                    f"Rollback CRL détecté : seq {crl.crl_seq} <= {self._last_crl_seq}",
                    reason="CRL_ROLLBACK_DETECTED",
                )
            newly_revoked = set(crl.revoked_cert_ids) - self._revoked_cert_ids
            self._revoked_cert_ids.update(crl.revoked_cert_ids)
            self._last_crl_seq = crl.crl_seq
            return newly_revoked

    def verify_cert_chain(
        self,
        cert_chain: Sequence[P256Certificate],
        required_scope: str,
        now_ts: Optional[float] = None,
    ) -> P256Certificate:
        """Valide une chaîne [ROOT, RUNTIME] ou [ROOT, RUNTIME, EPHEMERAL] pour un scope donné."""
        with self._lock:
            now = float(self._clock() if now_ts is None else now_ts)
            if not cert_chain or len(cert_chain) not in (2, 3):
                raise PKIValidationError(
                    "Chaîne PKI invalide : longueur 2 (ROOT->RUNTIME) ou 3 (ROOT->RUNTIME->EPHEMERAL) requise.",
                    reason="MALFORMED_CHAIN",
                )
            expected_tiers = ("ROOT", "RUNTIME") if len(cert_chain) == 2 else ("ROOT", "RUNTIME", "EPHEMERAL")
            for cert, expected_tier in zip(cert_chain, expected_tiers):
                if cert.tier != expected_tier:
                    raise PKIValidationError(
                        f"Tier inattendu : {cert.tier} != {expected_tier}",
                        reason="MALFORMED_CHAIN",
                    )

            root = cert_chain[0]
            if (
                root.cert_id != self.root_cert.cert_id
                or root.public_key_sec1_hex != self.root_cert.public_key_sec1_hex
                or root.key_fingerprint != self.root_cert.key_fingerprint
            ):
                raise PKIValidationError("Certificat racine non approuvé.", reason="UNTRUSTED_ROOT")

            for idx, cert in enumerate(cert_chain):
                try:
                    fp = fingerprint_from_sec1_hex(cert.public_key_sec1_hex)
                except Exception as exc:
                    raise PKIValidationError(f"Clé publique invalide : {exc}", reason="MALFORMED_CHAIN") from exc
                if fp != cert.key_fingerprint:
                    raise PKIValidationError("Empreinte certificat incohérente.", reason="MALFORMED_CHAIN")

                if cert.cert_id in self._revoked_cert_ids:
                    raise PKIValidationError(f"Certificat révoqué : {cert.cert_id}", reason="CERT_REVOKED")
                if now < cert.not_before_ts:
                    raise PKIValidationError(f"Certificat pas encore valide : {cert.cert_id}", reason="CERT_NOT_YET_VALID")
                if now > cert.not_after_ts:
                    raise PKIValidationError(f"Certificat expiré : {cert.cert_id}", reason="CERT_EXPIRED")

                parent = cert if idx == 0 else cert_chain[idx - 1]
                if cert.issuer_cert_id != parent.cert_id:
                    raise PKIValidationError(
                        f"Chaînage issuer_cert_id rompu sur {cert.cert_id}",
                        reason="INVALID_CHAIN_SIGNATURE",
                    )
                if not verify_canonical_json(parent.public_key_sec1_hex, cert.signable_dict(), cert.signature_b64):
                    raise PKIValidationError(
                        f"Signature invalide sur le certificat {cert.cert_id}",
                        reason="INVALID_CHAIN_SIGNATURE",
                    )

            leaf = cert_chain[-1]
            if len(cert_chain) == 3:
                runtime = cert_chain[1]
                if "ca:issue" not in runtime.allowed_scopes and required_scope not in runtime.allowed_scopes:
                    raise PKIValidationError(
                        f"Délégation de portée manquante sur RUNTIME {runtime.cert_id}",
                        reason="SCOPE_VIOLATION",
                    )

            if leaf.subject_role == "ai_system_agent" and required_scope == "human:ratify":
                raise PKIValidationError(
                    "Une IA ne peut jamais exercer la portée human:ratify.",
                    reason="AI_ROLE_FORBIDDEN",
                )
            if required_scope not in leaf.allowed_scopes:
                raise PKIValidationError(
                    f"Portée requise '{required_scope}' absente du certificat {leaf.cert_id}",
                    reason="SCOPE_VIOLATION",
                )
            return leaf

    def verify_signed_proof(
        self,
        envelope: SignedProofEnvelope,
        now_ts: Optional[float] = None,
    ) -> Tuple[P256Certificate, Dict[str, Any]]:
        """Vérifie la chaîne PKI, l'exclusion IA sur RATIFIEE et la signature P-256 de la preuve."""
        certs = [P256Certificate.from_dict(c) for c in envelope.cert_chain]
        leaf = self.verify_cert_chain(certs, required_scope="proof:sign", now_ts=now_ts)
        if leaf.cert_id != envelope.signer_cert_id:
            raise PKIValidationError(
                f"signer_cert_id={envelope.signer_cert_id} != feuille {leaf.cert_id}",
                reason="MALFORMED_CHAIN",
            )
        if not envelope.signature_b64.strip():
            raise PKIValidationError("Signature de preuve absente.", reason="SIGNATURE_MISSING")

        if not verify_canonical_json(leaf.public_key_sec1_hex, envelope.signable_dict(), envelope.signature_b64):
            raise PKIValidationError("Signature de l'enveloppe de preuve invalide.", reason="INVALID_PROOF_SIGNATURE")

        auth_val = _authority_to_int(envelope.proof_payload.get("authority", 0))
        if leaf.subject_role == "ai_system_agent" and auth_val >= 4:
            raise PKIValidationError(
                "Une IA ne peut pas signer une preuve de niveau RATIFIEE (4).",
                reason="AI_ROLE_FORBIDDEN",
            )
        return leaf, copy.deepcopy(envelope.proof_payload)

    def verify_governance_approval(
        self,
        approval_record: Dict[str, Any],
        cert_chain: Sequence[P256Certificate],
        now_ts: Optional[float] = None,
    ) -> P256Certificate:
        """Vérifie la signature humaine d'un GOVERNANCE_APPROVAL_RECORD."""
        sig = approval_record.get("human_signature_b64")
        cert_id = approval_record.get("human_cert_id")
        if not isinstance(sig, str) or not sig.strip():
            raise PKIValidationError("Signature humaine absente.", reason="SIGNATURE_MISSING")

        leaf = self.verify_cert_chain(cert_chain, required_scope="human:ratify", now_ts=now_ts)
        if leaf.cert_id != cert_id:
            raise PKIValidationError("human_cert_id ne correspond pas à la feuille PKI.", reason="MALFORMED_CHAIN")
        if leaf.subject_role != "human_authority_direction":
            reason = "AI_ROLE_FORBIDDEN" if leaf.subject_role == "ai_system_agent" else "SCOPE_VIOLATION"
            raise PKIValidationError(
                f"Rôle interdit pour approbation directionnelle : {leaf.subject_role}",
                reason=reason,
            )

        signable = copy.deepcopy(approval_record)
        signable["human_signature_b64"] = None
        if not verify_canonical_json(leaf.public_key_sec1_hex, signable, sig):
            raise PKIValidationError("Signature d'approbation humaine invalide.", reason="INVALID_PROOF_SIGNATURE")
        return leaf
