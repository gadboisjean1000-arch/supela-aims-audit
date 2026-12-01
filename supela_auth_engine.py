"""Moteur exécutable Supela SUPELA-AUTH-01 & SUPELA-AUTH-02 (0$ PMU, stdlib Python 3.10+).

Invariants appliqués en mode fail-closed :
- AUTH-01 : A(C) <= min_{p in P_req(C)} A(p), avec P_req(C) != vide et toutes les preuves admissibles et liées.
- AUTH-02 : recalcul dynamique du cône de dépendance, rétraction vers SUSPENDUE sans effacement historique,
            rejet de substitution non liée et détection de conservation silencieuse.
- Signatures ECDSA NIST P-256 (RFC 6979, low-S) : prouvent l'intégrité et l'authenticité d'émission
  (Source != Vérité != Preuve != Autorité).
"""
from __future__ import annotations

from collections import deque
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, IntEnum
import hashlib
import json
import threading
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple
import uuid

from supela_p256 import (
    CryptographicIntegrityError,
    P256KeyPair,
    canonical_json,
    fingerprint_from_sec1_hex,
    generate_p256_keypair,
    sign_canonical_json,
    verify_canonical_json,
)


class AuthorityLevel(IntEnum):
    """Niveaux d'autorité probante ordonnés de 0 (AUCUNE) à 4 (RATIFIEE)."""

    AUCUNE = 0
    DECLAREE = 1
    OBSERVEE = 2
    TESTEE = 3
    RATIFIEE = 4


class DecisionState(str, Enum):
    """États décisionnels explicites de la machine d'état AUTH-01 / AUTH-02."""

    PROPOSEE = "PROPOSEE"
    EVALUEE = "EVALUEE"
    BLOQUEE = "BLOQUEE"
    AUTORISEE = "AUTORISEE"
    RATIFIEE = "RATIFIEE"
    SUSPENDUE = "SUSPENDUE"
    REFUTEE = "REFUTEE"


ALLOWED_TRANSITIONS: Dict[DecisionState, FrozenSet[DecisionState]] = {
    DecisionState.PROPOSEE: frozenset({DecisionState.EVALUEE}),
    DecisionState.EVALUEE: frozenset(
        {DecisionState.BLOQUEE, DecisionState.AUTORISEE, DecisionState.REFUTEE}
    ),
    DecisionState.BLOQUEE: frozenset({DecisionState.EVALUEE, DecisionState.REFUTEE}),
    DecisionState.AUTORISEE: frozenset(
        {
            DecisionState.RATIFIEE,
            DecisionState.BLOQUEE,
            DecisionState.SUSPENDUE,
            DecisionState.REFUTEE,
        }
    ),
    DecisionState.RATIFIEE: frozenset(
        {DecisionState.BLOQUEE, DecisionState.SUSPENDUE, DecisionState.REFUTEE}
    ),
    DecisionState.SUSPENDUE: frozenset({DecisionState.EVALUEE, DecisionState.REFUTEE}),
    DecisionState.REFUTEE: frozenset(),
}

PROMOTION_STATES: FrozenSet[DecisionState] = frozenset(
    {DecisionState.AUTORISEE, DecisionState.RATIFIEE}
)

EVENT_TYPES: FrozenSet[str] = frozenset(
    {
        "AUTHORITY_GRANTED",
        "AUTHORITY_RECOMPUTED",
        "AUTHORITY_SUSPENDED",
        "AUTHORITY_RETRACTED",
        "AUTHORITY_RESTORED",
        "PROOF_ADDED",
        "PROOF_DEGRADED",
        "PROOF_REVOKED",
        "PROOF_REMOVED",
        "PROOF_RESTORED",
        "AUTHORITY_ORIGIN_BREACH",
    }
)

EVENT_SCHEMA_KEYS: FrozenSet[str] = frozenset(
    {
        "event_id",
        "event_type",
        "subject_id",
        "previous_state",
        "new_state",
        "previous_authority",
        "recomputed_authority",
        "trigger",
        "required_proofs",
        "invariant",
        "reason",
        "previous_event_id",
        "timestamp",
        "provenance",
        "signature",
    }
)


class AuthorityOriginBreach(PermissionError):
    """Violation d'autorité fail-closed (AUTH-01 / AUTH-02)."""

    code: str = "AUTHORITY_ORIGIN_BREACH"

    def __init__(self, message: str, reason: str = "", subject_id: str = "") -> None:
        super().__init__(message)
        self.reason = reason
        self.subject_id = subject_id


class InvalidStateTransition(ValueError):
    """Transition d'état absente du graphe déclaré."""

    code: str = "INVALID_STATE_TRANSITION"

    def __init__(
        self,
        message: str,
        from_state: Optional[DecisionState] = None,
        to_state: Optional[DecisionState] = None,
    ) -> None:
        super().__init__(message)
        self.from_state = from_state
        self.to_state = to_state


def _utc_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ProofRecord:
    """Enregistrement d'une preuve probante liée explicitement à un ou plusieurs sujets."""

    proof_id: str
    authority: AuthorityLevel
    admissible: bool = True
    bound_subjects: FrozenSet[str] = frozenset()
    provenance: Dict[str, str] = field(default_factory=dict)
    payload_hash: str = ""
    derived_from_subject_id: Optional[str] = None

    def __post_init__(self) -> None:
        if not str(self.proof_id or "").strip():
            raise ValueError("proof_id ne peut pas être vide")
        self.authority = AuthorityLevel(self.authority)
        self.admissible = bool(self.admissible)
        self.bound_subjects = frozenset(self.bound_subjects)
        self.provenance = (
            dict(self.provenance)
            if self.provenance
            else {"producer": "supela.proof", "mechanism": "proof_record"}
        )
        if not self.payload_hash:
            canonical = json.dumps(
                {
                    "proof_id": self.proof_id,
                    "authority": int(self.authority),
                    "bound_subjects": sorted(self.bound_subjects),
                    "provenance": self.provenance,
                    "derived_from_subject_id": self.derived_from_subject_id,
                },
                sort_keys=True,
                ensure_ascii=False,
            )
            self.payload_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def snapshot(self) -> Dict[str, Any]:
        """Retourne l'instantané canonique utilisé dans le journal AUTH-02."""
        return {
            "proof_id": self.proof_id,
            "authority": int(self.authority),
            "admissible": bool(self.admissible),
        }


@dataclass
class ConclusionRecord:
    """Conclusion soumise au contrôle d'autorité et à la machine d'état."""

    subject_id: str
    state: DecisionState = DecisionState.PROPOSEE
    current_authority: AuthorityLevel = AuthorityLevel.AUCUNE
    required_proof_ids: Tuple[str, ...] = ()
    supersedes_id: Optional[str] = None


def compute_event_hash(event: Dict[str, Any]) -> str:
    """Calcule l'empreinte SHA-256 canonique d'un événement AUTH-02."""
    return hashlib.sha256(canonical_json(event).encode("utf-8")).hexdigest()


def compute_merkle_root(records: Iterable[Dict[str, Any]]) -> str:
    """Calcule la racine de Merkle binaire SHA-256 sur une séquence d'événements."""
    leaves = [
        hashlib.sha256(b"\x00" + canonical_json(ev).encode("utf-8")).digest()
        for ev in records
    ]
    if not leaves:
        return hashlib.sha256(b"EMPTY_MERKLE_TREE").hexdigest()
    level = leaves
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: List[bytes] = []
        for idx in range(0, len(level), 2):
            next_level.append(hashlib.sha256(b"\x01" + level[idx] + level[idx + 1]).digest())
        level = next_level
    return level[0].hex()


def verify_event_signature(
    event: Dict[str, Any],
    expected_public_key_sec1: Optional[str] = None,
) -> bool:
    """Vérifie sans état la signature ECDSA P-256 et la provenance d'un événement."""
    if not isinstance(event, dict) or set(event.keys()) != EVENT_SCHEMA_KEYS:
        return False
    sig = event.get("signature")
    if not isinstance(sig, str) or not sig.strip():
        return False
    prov = event.get("provenance")
    if not isinstance(prov, dict):
        return False
    pub_hex = prov.get("signer_public_key_sec1")
    fp = prov.get("signer_key_fingerprint")
    if not isinstance(pub_hex, str) or not isinstance(fp, str):
        return False
    if expected_public_key_sec1 is not None:
        if pub_hex.strip().lower() != expected_public_key_sec1.strip().lower():
            return False
    try:
        if fingerprint_from_sec1_hex(pub_hex) != fp:
            return False
    except Exception:
        return False

    signable = copy.deepcopy(event)
    signable["signature"] = None
    return verify_canonical_json(pub_hex, signable, sig)


def verify_event_strict(event: Dict[str, Any], expected_public_key_sec1: str) -> str:
    """Vérifie un événement signé et lève CryptographicIntegrityError en cas d'anomalie."""
    if not isinstance(event, dict) or set(event.keys()) != EVENT_SCHEMA_KEYS:
        raise CryptographicIntegrityError(
            "Événement mal formé pour vérification cryptographique.",
            reason="MALFORMED_EVENT",
        )
    sig = event.get("signature")
    if not isinstance(sig, str) or not sig.strip():
        raise CryptographicIntegrityError(
            "Signature ECDSA P-256 absente ou nulle.",
            reason="SIGNATURE_MISSING",
        )
    prov = event.get("provenance")
    if not isinstance(prov, dict):
        raise CryptographicIntegrityError(
            "Provenance absente.",
            reason="MALFORMED_PROVENANCE",
        )
    pub_hex = prov.get("signer_public_key_sec1")
    fp = prov.get("signer_key_fingerprint")
    if not isinstance(pub_hex, str) or not isinstance(fp, str):
        raise CryptographicIntegrityError(
            "Clé publique ou empreinte manquante dans provenance.",
            reason="KEY_MISMATCH",
        )
    if pub_hex.strip().lower() != expected_public_key_sec1.strip().lower():
        raise CryptographicIntegrityError(
            "Substitution de clé détectée : clé publique inattendue.",
            reason="KEY_MISMATCH",
        )
    try:
        actual_fp = fingerprint_from_sec1_hex(pub_hex)
    except Exception as exc:
        raise CryptographicIntegrityError(
            f"Clé publique SEC1 invalide : {exc}",
            reason="KEY_MISMATCH",
        ) from exc
    if actual_fp != fp:
        raise CryptographicIntegrityError(
            "Empreinte de clé publique incohérente.",
            reason="KEY_MISMATCH",
        )

    signable = copy.deepcopy(event)
    signable["signature"] = None
    if not verify_canonical_json(expected_public_key_sec1, signable, sig):
        raise CryptographicIntegrityError(
            "Signature ECDSA P-256 invalide ou payload altéré.",
            reason="INVALID_SIGNATURE",
        )
    return compute_event_hash(event)


class SupelaAuthorityEngine:
    """Moteur fail-closed thread-safe de gouvernance d'autorité (AUTH-01, AUTH-02 & ECDSA P-256)."""

    def __init__(
        self,
        signer_keypair: Optional[P256KeyPair] = None,
        auto_sign: bool = True,
    ) -> None:
        self._lock = threading.RLock()
        self._auto_sign = bool(auto_sign)
        self._signer: Optional[P256KeyPair] = (
            signer_keypair
            if signer_keypair is not None
            else (generate_p256_keypair() if self._auto_sign else None)
        )
        self._proofs: Dict[str, ProofRecord] = {}
        self._conclusions: Dict[str, ConclusionRecord] = {}
        self._events: List[Dict[str, Any]] = []

    @property
    def signer_public_key_sec1(self) -> Optional[str]:
        return self._signer.public_key_sec1_hex() if self._signer is not None else None

    @property
    def signer_key_fingerprint(self) -> Optional[str]:
        return self._signer.key_fingerprint() if self._signer is not None else None

    @property
    def events(self) -> Tuple[Dict[str, Any], ...]:
        """Retourne une copie immuable des événements append-only."""
        with self._lock:
            return tuple(copy.deepcopy(e) for e in self._events)

    def event_count(self) -> int:
        with self._lock:
            return len(self._events)

    def events_since(self, index: int) -> List[Dict[str, Any]]:
        with self._lock:
            return [copy.deepcopy(e) for e in self._events[index:]]

    def get_conclusion(self, subject_id: str) -> ConclusionRecord:
        with self._lock:
            if subject_id not in self._conclusions:
                raise KeyError(f"Conclusion inconnue : {subject_id}")
            return copy.deepcopy(self._conclusions[subject_id])

    def get_proof(self, proof_id: str) -> Optional[ProofRecord]:
        with self._lock:
            proof = self._proofs.get(proof_id)
            return copy.deepcopy(proof) if proof is not None else None

    def _append_event(
        self,
        *,
        event_type: str,
        subject_id: str,
        previous_state: Optional[DecisionState],
        new_state: Optional[DecisionState],
        previous_authority: AuthorityLevel,
        recomputed_authority: AuthorityLevel,
        trigger: Dict[str, Any],
        required_proofs: List[Dict[str, Any]],
        invariant: str,
        reason: str,
        producer: str,
        mechanism: str,
    ) -> Dict[str, Any]:
        if event_type not in EVENT_TYPES:
            raise ValueError(f"Type d'événement inconnu : {event_type}")
        prev_id = self._events[-1]["event_id"] if self._events else None
        prov: Dict[str, Any] = {"producer": producer, "mechanism": mechanism}
        if self._signer is not None:
            prov["signer_key_fingerprint"] = self._signer.key_fingerprint()
            prov["signer_public_key_sec1"] = self._signer.public_key_sec1_hex()
        event: Dict[str, Any] = {
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "subject_id": subject_id,
            "previous_state": previous_state.value if previous_state is not None else None,
            "new_state": new_state.value if new_state is not None else None,
            "previous_authority": int(previous_authority),
            "recomputed_authority": int(recomputed_authority),
            "trigger": copy.deepcopy(trigger),
            "required_proofs": copy.deepcopy(required_proofs),
            "invariant": invariant,
            "reason": reason,
            "previous_event_id": prev_id,
            "timestamp": _utc_rfc3339(),
            "provenance": prov,
            "signature": None,
        }
        if self._signer is not None:
            event["signature"] = sign_canonical_json(self._signer, event)
        self._events.append(event)
        return copy.deepcopy(event)

    def _required_proof_snapshots(self, required_proof_ids: Iterable[str]) -> List[Dict[str, Any]]:
        snapshots: List[Dict[str, Any]] = []
        for pid in required_proof_ids:
            proof = self._proofs.get(pid)
            if proof is None:
                snapshots.append({"proof_id": pid, "authority": int(AuthorityLevel.AUCUNE), "admissible": False})
            else:
                snapshots.append(proof.snapshot())
        return snapshots

    def _was_retracted(self, subject_id: str) -> bool:
        return any(
            e["subject_id"] == subject_id and e["event_type"] == "AUTHORITY_RETRACTED"
            for e in self._events
        )

    def register_proof(
        self,
        proof: ProofRecord,
        producer: str = "supela.engine",
        mechanism: str = "proof_registration",
    ) -> None:
        """Enregistre une preuve dans le registre actif et journalise PROOF_ADDED."""
        with self._lock:
            stored = copy.deepcopy(proof)
            self._proofs[stored.proof_id] = stored
            self._append_event(
                event_type="PROOF_ADDED",
                subject_id=stored.proof_id,
                previous_state=None,
                new_state=None,
                previous_authority=AuthorityLevel.AUCUNE,
                recomputed_authority=stored.authority,
                trigger={"type": "PROOF_ADDED", "proof_id": stored.proof_id},
                required_proofs=[stored.snapshot()],
                invariant="AUTH-01",
                reason="PROOF_REGISTERED",
                producer=producer,
                mechanism=mechanism,
            )

    def create_conclusion(
        self,
        subject_id: str,
        required_proof_ids: Iterable[str] = (),
        supersedes_id: Optional[str] = None,
    ) -> ConclusionRecord:
        """Crée une conclusion en état initial PROPOSEE avec autorité AUCUNE."""
        with self._lock:
            if not str(subject_id or "").strip():
                raise ValueError("subject_id ne peut pas être vide")
            if subject_id in self._conclusions:
                raise ValueError(f"Conclusion déjà existante : {subject_id}")
            if supersedes_id is not None and supersedes_id not in self._conclusions:
                raise KeyError(f"Conclusion remplacée inconnue : {supersedes_id}")
            req_tuple = tuple(dict.fromkeys(str(pid) for pid in required_proof_ids))
            rec = ConclusionRecord(
                subject_id=subject_id,
                state=DecisionState.PROPOSEE,
                current_authority=AuthorityLevel.AUCUNE,
                required_proof_ids=req_tuple,
                supersedes_id=supersedes_id,
            )
            self._conclusions[subject_id] = rec
            return copy.deepcopy(rec)

    def compute_supported_authority(
        self, subject_id: str
    ) -> Tuple[AuthorityLevel, bool, str, List[Dict[str, Any]]]:
        """Calcule A*(C, t) = min A(p) sous réserve d'existence, d'admissibilité et de liaison."""
        with self._lock:
            if subject_id not in self._conclusions:
                raise KeyError(f"Conclusion inconnue : {subject_id}")
            c = self._conclusions[subject_id]
            snapshots = self._required_proof_snapshots(c.required_proof_ids)
            if not c.required_proof_ids:
                return AuthorityLevel.AUCUNE, False, "NO_REQUIRED_PROOF", snapshots

            levels: List[AuthorityLevel] = []
            for pid in c.required_proof_ids:
                proof = self._proofs.get(pid)
                if proof is None:
                    return AuthorityLevel.AUCUNE, False, f"PROOF_MISSING:{pid}", snapshots
                if not proof.admissible:
                    return AuthorityLevel.AUCUNE, False, f"PROOF_INADMISSIBLE:{pid}", snapshots
                if subject_id not in proof.bound_subjects:
                    return AuthorityLevel.AUCUNE, False, f"PROOF_UNBOUND:{pid}", snapshots
                levels.append(proof.authority)

            return min(levels), True, "SUPPORTED", snapshots

    def transition(
        self,
        subject_id: str,
        target_state: DecisionState,
        requested_authority: Optional[AuthorityLevel] = None,
        producer: str = "supela.engine",
        mechanism: str = "state_transition",
    ) -> ConclusionRecord:
        """Exécute une transition déclarée en appliquant AUTH-01 sur toute promotion."""
        with self._lock:
            if subject_id not in self._conclusions:
                raise KeyError(f"Conclusion inconnue : {subject_id}")
            c = self._conclusions[subject_id]
            target = DecisionState(target_state)

            if target not in ALLOWED_TRANSITIONS[c.state]:
                raise InvalidStateTransition(
                    f"INVALID_STATE_TRANSITION: {c.state.value} -> {target.value} interdite",
                    from_state=c.state,
                    to_state=target,
                )

            prev_state = c.state
            prev_auth = c.current_authority
            supported_auth, supported_ok, reason, snapshots = self.compute_supported_authority(subject_id)

            if target in PROMOTION_STATES:
                req_auth = (
                    AuthorityLevel(requested_authority)
                    if requested_authority is not None
                    else (AuthorityLevel.TESTEE if target == DecisionState.AUTORISEE else AuthorityLevel.RATIFIEE)
                )
                if not supported_ok or req_auth <= AuthorityLevel.AUCUNE or req_auth > supported_auth:
                    breach_reason = reason if not supported_ok else (
                        "REQUESTED_AUTHORITY_AUCUNE"
                        if req_auth <= AuthorityLevel.AUCUNE
                        else "AUTHORITY_AMPLIFICATION_REJECTED"
                    )
                    self._append_event(
                        event_type="AUTHORITY_ORIGIN_BREACH",
                        subject_id=subject_id,
                        previous_state=prev_state,
                        new_state=prev_state,
                        previous_authority=prev_auth,
                        recomputed_authority=supported_auth if supported_ok else AuthorityLevel.AUCUNE,
                        trigger={
                            "type": "PROMOTION_ATTEMPT",
                            "target_state": target.value,
                            "requested_authority": int(req_auth),
                        },
                        required_proofs=snapshots,
                        invariant="AUTH-01",
                        reason=breach_reason,
                        producer=producer,
                        mechanism=mechanism,
                    )
                    raise AuthorityOriginBreach(
                        f"AUTHORITY_ORIGIN_BREACH ({breach_reason}): {subject_id} demande {req_auth.name} > {supported_auth.name}",
                        reason=breach_reason,
                        subject_id=subject_id,
                    )

                c.state = target
                c.current_authority = req_auth
                ev_type = "AUTHORITY_RESTORED" if self._was_retracted(subject_id) else "AUTHORITY_GRANTED"
                self._append_event(
                    event_type=ev_type,
                    subject_id=subject_id,
                    previous_state=prev_state,
                    new_state=target,
                    previous_authority=prev_auth,
                    recomputed_authority=req_auth,
                    trigger={"type": "STATE_PROMOTION", "target_state": target.value},
                    required_proofs=snapshots,
                    invariant="AUTH-01",
                    reason="SUPPORTED_PROMOTION",
                    producer=producer,
                    mechanism=mechanism,
                )
                return copy.deepcopy(c)

            # Transitions hors promotion (EVALUEE, BLOQUEE, SUSPENDUE, REFUTEE)
            c.state = target
            if target in (DecisionState.REFUTEE, DecisionState.BLOQUEE):
                c.current_authority = AuthorityLevel.AUCUNE
                ev_type = "AUTHORITY_RECOMPUTED"
            elif target == DecisionState.SUSPENDUE:
                c.current_authority = supported_auth if supported_ok else AuthorityLevel.AUCUNE
                ev_type = "AUTHORITY_SUSPENDED"
            else:  # EVALUEE
                c.current_authority = AuthorityLevel.AUCUNE
                ev_type = "AUTHORITY_RECOMPUTED"

            self._append_event(
                event_type=ev_type,
                subject_id=subject_id,
                previous_state=prev_state,
                new_state=target,
                previous_authority=prev_auth,
                recomputed_authority=c.current_authority,
                trigger={"type": "STATE_TRANSITION", "target_state": target.value},
                required_proofs=snapshots,
                invariant="AUTH-01",
                reason=f"TRANSITION_TO_{target.value}",
                producer=producer,
                mechanism=mechanism,
            )
            return copy.deepcopy(c)

    def degrade_proof(
        self,
        proof_id: str,
        new_authority: AuthorityLevel,
        producer: str = "supela.engine",
        mechanism: str = "proof_degradation",
    ) -> List[Dict[str, Any]]:
        """Dégrade l'autorité d'une preuve et recalcule le cône de dépendance (AUTH-02)."""
        with self._lock:
            if proof_id not in self._proofs:
                raise KeyError(f"Preuve inconnue : {proof_id}")
            proof = self._proofs[proof_id]
            prev_auth = proof.authority
            target_auth = AuthorityLevel(new_authority)
            proof.authority = target_auth
            trigger = {
                "type": "PROOF_DEGRADED",
                "proof_id": proof_id,
                "previous_proof_authority": int(prev_auth),
                "current_proof_authority": int(target_auth),
            }
            self._append_event(
                event_type="PROOF_DEGRADED",
                subject_id=proof_id,
                previous_state=None,
                new_state=None,
                previous_authority=prev_auth,
                recomputed_authority=target_auth,
                trigger=trigger,
                required_proofs=[proof.snapshot()],
                invariant="AUTH-02",
                reason="PROOF_AUTHORITY_DEGRADED",
                producer=producer,
                mechanism=mechanism,
            )
            return self._recompute_dependency_cone(proof_id, trigger, producer=producer, mechanism=mechanism)

    def revoke_proof(
        self,
        proof_id: str,
        producer: str = "supela.engine",
        mechanism: str = "proof_revocation",
    ) -> List[Dict[str, Any]]:
        """Rend une preuve inadmissible et rétracte les autorités dépendantes (AUTH-02)."""
        with self._lock:
            if proof_id not in self._proofs:
                raise KeyError(f"Preuve inconnue : {proof_id}")
            proof = self._proofs[proof_id]
            prev_auth = proof.authority
            proof.admissible = False
            trigger = {
                "type": "PROOF_REVOKED",
                "proof_id": proof_id,
                "previous_proof_authority": int(prev_auth),
                "current_proof_authority": int(AuthorityLevel.AUCUNE),
            }
            self._append_event(
                event_type="PROOF_REVOKED",
                subject_id=proof_id,
                previous_state=None,
                new_state=None,
                previous_authority=prev_auth,
                recomputed_authority=AuthorityLevel.AUCUNE,
                trigger=trigger,
                required_proofs=[proof.snapshot()],
                invariant="AUTH-02",
                reason="PROOF_MARKED_INADMISSIBLE",
                producer=producer,
                mechanism=mechanism,
            )
            return self._recompute_dependency_cone(proof_id, trigger, producer=producer, mechanism=mechanism)

    def remove_proof(
        self,
        proof_id: str,
        producer: str = "supela.engine",
        mechanism: str = "proof_removal",
    ) -> List[Dict[str, Any]]:
        """Supprime une preuve du registre actif sans effacer l'historique (AUTH-02)."""
        with self._lock:
            if proof_id not in self._proofs:
                raise KeyError(f"Preuve inconnue : {proof_id}")
            proof = self._proofs.pop(proof_id)
            trigger = {
                "type": "PROOF_REMOVED",
                "proof_id": proof_id,
                "previous_proof_authority": int(proof.authority),
                "current_proof_authority": int(AuthorityLevel.AUCUNE),
            }
            self._append_event(
                event_type="PROOF_REMOVED",
                subject_id=proof_id,
                previous_state=None,
                new_state=None,
                previous_authority=proof.authority,
                recomputed_authority=AuthorityLevel.AUCUNE,
                trigger=trigger,
                required_proofs=[{"proof_id": proof_id, "authority": int(AuthorityLevel.AUCUNE), "admissible": False}],
                invariant="AUTH-02",
                reason="PROOF_REMOVED_FROM_REGISTRY",
                producer=producer,
                mechanism=mechanism,
            )
            return self._recompute_dependency_cone(proof_id, trigger, producer=producer, mechanism=mechanism)

    def restore_proof(
        self,
        proof_id: str,
        authority: Optional[AuthorityLevel] = None,
        admissible: bool = True,
        producer: str = "supela.engine",
        mechanism: str = "proof_restoration",
    ) -> ProofRecord:
        """Restaure une preuve sans jamais supprimer les événements antérieurs de rétraction."""
        with self._lock:
            if proof_id not in self._proofs:
                raise KeyError(f"Preuve inconnue : {proof_id}")
            proof = self._proofs[proof_id]
            prev_auth = proof.authority
            if authority is not None:
                proof.authority = AuthorityLevel(authority)
            proof.admissible = bool(admissible)
            self._append_event(
                event_type="PROOF_RESTORED",
                subject_id=proof_id,
                previous_state=None,
                new_state=None,
                previous_authority=prev_auth,
                recomputed_authority=proof.authority if proof.admissible else AuthorityLevel.AUCUNE,
                trigger={
                    "type": "PROOF_RESTORED",
                    "proof_id": proof_id,
                    "previous_proof_authority": int(prev_auth),
                    "current_proof_authority": int(proof.authority),
                },
                required_proofs=[proof.snapshot()],
                invariant="AUTH-02",
                reason="PROOF_RESTORED_REQUIRES_REEVALUATION",
                producer=producer,
                mechanism=mechanism,
            )
            return copy.deepcopy(proof)

    def substitute_proof(
        self,
        subject_id: str,
        old_proof_id: str,
        replacement_proof_id: str,
        producer: str = "supela.engine",
        mechanism: str = "proof_substitution",
    ) -> ConclusionRecord:
        """Tente de substituer une preuve requise : rejette toute preuve non liée au sujet (AUTH-02)."""
        with self._lock:
            if subject_id not in self._conclusions:
                raise KeyError(f"Conclusion inconnue : {subject_id}")
            c = self._conclusions[subject_id]
            if old_proof_id not in c.required_proof_ids:
                raise KeyError(f"{old_proof_id} n'est pas requise pour {subject_id}")

            rep = self._proofs.get(replacement_proof_id)
            valid_rep = (
                rep is not None
                and rep.admissible
                and subject_id in rep.bound_subjects
                and rep.authority > AuthorityLevel.AUCUNE
            )

            if not valid_rep:
                supported_auth, supported_ok, _, snapshots = self.compute_supported_authority(subject_id)
                if c.state in PROMOTION_STATES and (not supported_ok or c.current_authority > supported_auth):
                    prev_state, prev_auth = c.state, c.current_authority
                    c.state = DecisionState.SUSPENDUE
                    c.current_authority = supported_auth if supported_ok else AuthorityLevel.AUCUNE
                    self._append_event(
                        event_type="AUTHORITY_RETRACTED",
                        subject_id=subject_id,
                        previous_state=prev_state,
                        new_state=DecisionState.SUSPENDUE,
                        previous_authority=prev_auth,
                        recomputed_authority=c.current_authority,
                        trigger={
                            "type": "PROOF_SUBSTITUTION_FAILED",
                            "old_proof_id": old_proof_id,
                            "replacement_proof_id": replacement_proof_id,
                        },
                        required_proofs=snapshots,
                        invariant="AUTH-02",
                        reason="DERIVED_AUTHORITY_NO_LONGER_SUPPORTED",
                        producer=producer,
                        mechanism=mechanism,
                    )

                self._append_event(
                    event_type="AUTHORITY_ORIGIN_BREACH",
                    subject_id=subject_id,
                    previous_state=c.state,
                    new_state=c.state,
                    previous_authority=c.current_authority,
                    recomputed_authority=supported_auth if supported_ok else AuthorityLevel.AUCUNE,
                    trigger={
                        "type": "PROOF_SUBSTITUTION_ATTEMPT",
                        "old_proof_id": old_proof_id,
                        "replacement_proof_id": replacement_proof_id,
                    },
                    required_proofs=snapshots,
                    invariant="AUTH-02",
                    reason="PROOF_SUBSTITUTION_REJECTED",
                    producer=producer,
                    mechanism=mechanism,
                )
                raise AuthorityOriginBreach(
                    f"AUTHORITY_ORIGIN_BREACH (PROOF_SUBSTITUTION_REJECTED): {replacement_proof_id} non liée/inadmissible pour {subject_id}",
                    reason="PROOF_SUBSTITUTION_REJECTED",
                    subject_id=subject_id,
                )

            c.required_proof_ids = tuple(
                replacement_proof_id if pid == old_proof_id else pid for pid in c.required_proof_ids
            )
            supported_auth, supported_ok, _, snapshots = self.compute_supported_authority(subject_id)
            if c.state in PROMOTION_STATES and (not supported_ok or c.current_authority > supported_auth):
                prev_state, prev_auth = c.state, c.current_authority
                c.state = DecisionState.SUSPENDUE
                c.current_authority = supported_auth if supported_ok else AuthorityLevel.AUCUNE
                self._append_event(
                    event_type="AUTHORITY_RETRACTED",
                    subject_id=subject_id,
                    previous_state=prev_state,
                    new_state=DecisionState.SUSPENDUE,
                    previous_authority=prev_auth,
                    recomputed_authority=c.current_authority,
                    trigger={
                        "type": "PROOF_SUBSTITUTED",
                        "old_proof_id": old_proof_id,
                        "replacement_proof_id": replacement_proof_id,
                    },
                    required_proofs=snapshots,
                    invariant="AUTH-02",
                    reason="DERIVED_AUTHORITY_NO_LONGER_SUPPORTED",
                    producer=producer,
                    mechanism=mechanism,
                )
            else:
                self._append_event(
                    event_type="AUTHORITY_RECOMPUTED",
                    subject_id=subject_id,
                    previous_state=c.state,
                    new_state=c.state,
                    previous_authority=c.current_authority,
                    recomputed_authority=supported_auth if supported_ok else AuthorityLevel.AUCUNE,
                    trigger={
                        "type": "PROOF_SUBSTITUTED",
                        "old_proof_id": old_proof_id,
                        "replacement_proof_id": replacement_proof_id,
                    },
                    required_proofs=snapshots,
                    invariant="AUTH-02",
                    reason="PROOF_SUBSTITUTION_ACCEPTED",
                    producer=producer,
                    mechanism=mechanism,
                )
            return copy.deepcopy(c)

    def _recompute_dependency_cone(
        self,
        root_proof_id: str,
        root_trigger: Dict[str, Any],
        producer: str = "supela.engine",
        mechanism: str = "dependency_cone_recompute",
    ) -> List[Dict[str, Any]]:
        """Propage le recalcul de proche en proche sur les conclusions et preuves dérivées."""
        emitted: List[Dict[str, Any]] = []
        queue: deque[Tuple[str, Dict[str, Any]]] = deque([(root_proof_id, root_trigger)])
        visited_proofs: set[str] = set()

        while queue:
            pid, trigger = queue.popleft()
            if pid in visited_proofs:
                continue
            visited_proofs.add(pid)

            for c in self._conclusions.values():
                if pid not in c.required_proof_ids:
                    continue
                supported_auth, supported_ok, _, snapshots = self.compute_supported_authority(c.subject_id)
                eff_auth = supported_auth if supported_ok else AuthorityLevel.AUCUNE

                if c.state in PROMOTION_STATES and (not supported_ok or c.current_authority > eff_auth):
                    prev_state = c.state
                    prev_auth = c.current_authority
                    c.state = DecisionState.SUSPENDUE
                    c.current_authority = eff_auth
                    ev = self._append_event(
                        event_type="AUTHORITY_RETRACTED",
                        subject_id=c.subject_id,
                        previous_state=prev_state,
                        new_state=DecisionState.SUSPENDUE,
                        previous_authority=prev_auth,
                        recomputed_authority=eff_auth,
                        trigger=trigger,
                        required_proofs=snapshots,
                        invariant="AUTH-02",
                        reason="DERIVED_AUTHORITY_NO_LONGER_SUPPORTED",
                        producer=producer,
                        mechanism=mechanism,
                    )
                    emitted.append(ev)

                    # Propagation transitive vers toute preuve dérivée de cette conclusion
                    for derived in self._proofs.values():
                        if derived.derived_from_subject_id != c.subject_id:
                            continue
                        d_prev_auth = derived.authority
                        if not supported_ok:
                            derived.admissible = False
                            d_trigger = {
                                "type": "DERIVED_PROOF_REVOKED",
                                "proof_id": derived.proof_id,
                                "source_subject_id": c.subject_id,
                                "previous_proof_authority": int(d_prev_auth),
                                "current_proof_authority": int(AuthorityLevel.AUCUNE),
                            }
                            self._append_event(
                                event_type="PROOF_REVOKED",
                                subject_id=derived.proof_id,
                                previous_state=None,
                                new_state=None,
                                previous_authority=d_prev_auth,
                                recomputed_authority=AuthorityLevel.AUCUNE,
                                trigger=d_trigger,
                                required_proofs=[derived.snapshot()],
                                invariant="AUTH-02",
                                reason="TRANSITIVE_SOURCE_RETRACTED",
                                producer=producer,
                                mechanism=mechanism,
                            )
                            queue.append((derived.proof_id, d_trigger))
                        elif derived.authority > eff_auth:
                            derived.authority = eff_auth
                            d_trigger = {
                                "type": "DERIVED_PROOF_DEGRADED",
                                "proof_id": derived.proof_id,
                                "source_subject_id": c.subject_id,
                                "previous_proof_authority": int(d_prev_auth),
                                "current_proof_authority": int(eff_auth),
                            }
                            self._append_event(
                                event_type="PROOF_DEGRADED",
                                subject_id=derived.proof_id,
                                previous_state=None,
                                new_state=None,
                                previous_authority=d_prev_auth,
                                recomputed_authority=eff_auth,
                                trigger=d_trigger,
                                required_proofs=[derived.snapshot()],
                                invariant="AUTH-02",
                                reason="TRANSITIVE_SOURCE_DEGRADED",
                                producer=producer,
                                mechanism=mechanism,
                            )
                            queue.append((derived.proof_id, d_trigger))

                elif c.state == DecisionState.SUSPENDUE and c.current_authority > eff_auth:
                    prev_auth = c.current_authority
                    c.current_authority = eff_auth
                    ev = self._append_event(
                        event_type="AUTHORITY_RECOMPUTED",
                        subject_id=c.subject_id,
                        previous_state=DecisionState.SUSPENDUE,
                        new_state=DecisionState.SUSPENDUE,
                        previous_authority=prev_auth,
                        recomputed_authority=eff_auth,
                        trigger=trigger,
                        required_proofs=snapshots,
                        invariant="AUTH-02",
                        reason="SUSPENDED_AUTHORITY_RECOMPUTED",
                        producer=producer,
                        mechanism=mechanism,
                    )
                    emitted.append(ev)

        return emitted

    def assert_authority_valid(
        self, subject_id: str, producer: str = "supela.guard", mechanism: str = "invariant_check"
    ) -> Tuple[DecisionState, AuthorityLevel, AuthorityLevel]:
        """Vérifie A(C, t) <= A*(C, t) en temps réel ; lève AUTHORITY_ORIGIN_BREACH en cas d'écart."""
        with self._lock:
            if subject_id not in self._conclusions:
                raise KeyError(f"Conclusion inconnue : {subject_id}")
            c = self._conclusions[subject_id]
            supported_auth, supported_ok, reason, snapshots = self.compute_supported_authority(subject_id)
            eff_auth = supported_auth if supported_ok else AuthorityLevel.AUCUNE

            if c.state in PROMOTION_STATES and (
                not supported_ok
                or c.current_authority <= AuthorityLevel.AUCUNE
                or c.current_authority > eff_auth
            ):
                self._append_event(
                    event_type="AUTHORITY_ORIGIN_BREACH",
                    subject_id=subject_id,
                    previous_state=c.state,
                    new_state=c.state,
                    previous_authority=c.current_authority,
                    recomputed_authority=eff_auth,
                    trigger={"type": "INVARIANT_AUDIT", "reason": reason},
                    required_proofs=snapshots,
                    invariant="AUTH-02",
                    reason="SILENT_AUTHORITY_RETENTION_ATTEMPT",
                    producer=producer,
                    mechanism=mechanism,
                )
                raise AuthorityOriginBreach(
                    f"AUTHORITY_ORIGIN_BREACH (SILENT_AUTHORITY_RETENTION_ATTEMPT): {subject_id} en {c.state.value} ({reason})",
                    reason="SILENT_AUTHORITY_RETENTION_ATTEMPT",
                    subject_id=subject_id,
                )
            return c.state, c.current_authority, eff_auth

    def attempt_silent_retention(
        self,
        subject_id: str,
        expected_state: DecisionState,
        expected_authority: AuthorityLevel,
        producer: str = "adversary",
        mechanism: str = "silent_retention_probe",
    ) -> None:
        """Sonde adversariale : échoue en AUTHORITY_ORIGIN_BREACH si la conservation silencieuse est tentée."""
        with self._lock:
            if subject_id not in self._conclusions:
                raise KeyError(f"Conclusion inconnue : {subject_id}")
            c = self._conclusions[subject_id]
            exp_state = DecisionState(expected_state)
            exp_auth = AuthorityLevel(expected_authority)
            supported_auth, supported_ok, _, snapshots = self.compute_supported_authority(subject_id)
            eff_auth = supported_auth if supported_ok else AuthorityLevel.AUCUNE

            if exp_state in PROMOTION_STATES and (
                not supported_ok
                or exp_auth > eff_auth
                or c.state != exp_state
                or c.current_authority != exp_auth
            ):
                self._append_event(
                    event_type="AUTHORITY_ORIGIN_BREACH",
                    subject_id=subject_id,
                    previous_state=c.state,
                    new_state=exp_state,
                    previous_authority=c.current_authority,
                    recomputed_authority=eff_auth,
                    trigger={
                        "type": "SILENT_RETENTION_PROBE",
                        "expected_state": exp_state.value,
                        "expected_authority": int(exp_auth),
                    },
                    required_proofs=snapshots,
                    invariant="AUTH-02",
                    reason="SILENT_AUTHORITY_RETENTION_ATTEMPT",
                    producer=producer,
                    mechanism=mechanism,
                )
                raise AuthorityOriginBreach(
                    f"AUTHORITY_ORIGIN_BREACH (SILENT_AUTHORITY_RETENTION_ATTEMPT): {subject_id} ne peut conserver {exp_state.value}/{exp_auth.name}",
                    reason="SILENT_AUTHORITY_RETENTION_ATTEMPT",
                    subject_id=subject_id,
                )

    def verify_event_chain(self, require_signatures: bool = True) -> bool:
        """Valide le schéma, le chaînage previous_event_id et les signatures ECDSA P-256."""
        with self._lock:
            return verify_event_records(
                self._events,
                expected_public_key_sec1=self.signer_public_key_sec1,
                require_signatures=(require_signatures and self._signer is not None),
            )


def verify_event_records(
    records: Iterable[Dict[str, Any]],
    expected_public_key_sec1: Optional[str] = None,
    require_signatures: bool = False,
) -> bool:
    """Valide une séquence d'événements AUTH-02 (schéma, chaînage previous_event_id et signatures)."""
    prev_id: Optional[str] = None
    for idx, ev in enumerate(records):
        if not isinstance(ev, dict):
            return False
        if set(ev.keys()) != EVENT_SCHEMA_KEYS:
            return False
        if ev["event_type"] not in EVENT_TYPES:
            return False
        if not isinstance(ev["event_id"], str) or not ev["event_id"]:
            return False
        if idx == 0 and ev["previous_event_id"] is not None:
            return False
        if idx > 0 and ev["previous_event_id"] != prev_id:
            return False
        if not isinstance(ev["previous_authority"], int) or not isinstance(ev["recomputed_authority"], int):
            return False
        if not isinstance(ev["trigger"], dict):
            return False
        if not isinstance(ev["required_proofs"], list):
            return False
        for rp in ev["required_proofs"]:
            if not isinstance(rp, dict) or set(rp.keys()) != {"proof_id", "authority", "admissible"}:
                return False
        prov = ev["provenance"]
        if not isinstance(prov, dict) or "producer" not in prov or "mechanism" not in prov:
            return False
        sig = ev["signature"]
        if sig is not None and not isinstance(sig, str):
            return False
        if require_signatures or expected_public_key_sec1 is not None or sig is not None:
            if not verify_event_signature(ev, expected_public_key_sec1=expected_public_key_sec1):
                return False
        prev_id = ev["event_id"]
    return True
