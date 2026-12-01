"""Sidecar HTTP loopback (127.0.0.1) + persistance SQLite WAL pour Supela AUTH-01/AUTH-02.

Architecture :
- Validation unitaire d'événements (/verify-event) sans état et sans verrou d'écriture.
- Opérations causales AUTH-01 / AUTH-02 et écriture SQLite WAL sérialisées sous RLock (zéro split-brain).
- Métrologie temps réel p50 / p95 / p99 en millisecondes.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from supela_auth_engine import (
    AuthorityLevel,
    AuthorityOriginBreach,
    DecisionState,
    InvalidStateTransition,
    ProofRecord,
    SupelaAuthorityEngine,
    compute_event_hash,
    compute_merkle_root,
    verify_event_records,
    verify_event_strict,
)
from supela_p256 import CryptographicIntegrityError, P256KeyPair
from supela_pki import (
    P256Certificate,
    PKIValidationError,
    PKIVerifier,
    SignedProofEnvelope,
    SignedRevocationList,
)
from audit_integrity_gate import evaluate_network_integrity

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def compute_latency_percentiles(samples_ms: Iterable[float]) -> Dict[str, Any]:
    """Calcule count, min, mean, p50, p95, p99 en millisecondes."""
    vals = sorted(float(x) for x in samples_ms)
    n = len(vals)
    if n == 0:
        return {"count": 0, "min_ms": 0.0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0}

    def _pct(p: float) -> float:
        idx = min(n - 1, max(0, math.ceil((p / 100.0) * n) - 1))
        return round(vals[idx], 3)

    return {
        "count": n,
        "min_ms": round(vals[0], 3),
        "mean_ms": round(sum(vals) / n, 3),
        "p50_ms": _pct(50.0),
        "p95_ms": _pct(95.0),
        "p99_ms": _pct(99.0),
        "max_ms": round(vals[-1], 3),
    }


class SQLiteEventLedger:
    """Journal append-only SQLite en mode WAL vérifiant la continuité previous_event_id."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=10.0)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                previous_event_id TEXT,
                event_json TEXT NOT NULL,
                event_sha256 TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def append_events(self, new_events: Iterable[Dict[str, Any]]) -> int:
        events_list = list(new_events)
        if not events_list:
            return 0
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                row = cur.execute(
                    "SELECT event_id FROM events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                last_id = row[0] if row is not None else None
                inserted = 0
                for ev in events_list:
                    if ev["previous_event_id"] != last_id:
                        raise RuntimeError(
                            f"Split-brain détecté : previous_event_id={ev['previous_event_id']} != {last_id}"
                        )
                    ev_json = json.dumps(ev, ensure_ascii=False, sort_keys=True)
                    ev_hash = compute_event_hash(ev)
                    cur.execute(
                        "INSERT INTO events (event_id, previous_event_id, event_json, event_sha256) VALUES (?, ?, ?, ?)",
                        (ev["event_id"], ev["previous_event_id"], ev_json, ev_hash),
                    )
                    last_id = ev["event_id"]
                    inserted += 1
                self._conn.commit()
                return inserted
            except Exception:
                self._conn.rollback()
                raise

    def load_all_events(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_json FROM events ORDER BY seq ASC"
            ).fetchall()
            return [json.loads(r[0]) for r in rows]

    def verify_integrity(self, expected_public_key_sec1: Optional[str]) -> Dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, event_id, previous_event_id, event_json, event_sha256 FROM events ORDER BY seq ASC"
            ).fetchall()
        events: List[Dict[str, Any]] = []
        hash_ok = True
        split_brain = False
        prev_id: Optional[str] = None
        for _, ev_id, prev_ev_id, ev_json, stored_sha in rows:
            ev = json.loads(ev_json)
            if ev["event_id"] != ev_id or prev_ev_id != prev_id:
                split_brain = True
            if compute_event_hash(ev) != stored_sha:
                hash_ok = False
            prev_id = ev_id
            events.append(ev)

        chain_valid = verify_event_records(
            events,
            expected_public_key_sec1=expected_public_key_sec1,
            require_signatures=(expected_public_key_sec1 is not None),
        )
        return {
            "events_count": len(events),
            "chain_valid": bool(chain_valid and hash_ok and not split_brain),
            "signatures_valid": bool(chain_valid),
            "split_brain_detected": bool(split_brain),
            "merkle_root": compute_merkle_root(events),
        }


class SupelaSidecarServer:
    """Serveur HTTP loopback multi-threadé encapsulant SupelaAuthorityEngine + SQLite WAL."""

    def __init__(
        self,
        db_path: str | Path,
        host: str = "127.0.0.1",
        port: int = 0,
        signer_keypair: Optional[P256KeyPair] = None,
        pki_verifier: Optional[PKIVerifier] = None,
        repo_dir: Optional[str | Path] = None,
        human_public_chain: Optional[List[P256Certificate]] = None,
    ) -> None:
        if host not in ALLOWED_LOOPBACK_HOSTS:
            raise ValueError(f"Hôte non loopback refusé en fail-closed : {host}")
        self.host = host
        self.engine = SupelaAuthorityEngine(signer_keypair=signer_keypair, auto_sign=True)
        self.ledger = SQLiteEventLedger(db_path)
        self.pki_verifier = pki_verifier
        self.repo_dir = Path(repo_dir) if repo_dir is not None else Path(__file__).resolve().parent
        self.human_public_chain = list(human_public_chain) if human_public_chain is not None else None
        self._proofs_by_cert_id: Dict[str, List[str]] = {}
        self._write_lock = threading.RLock()
        self._metrics_lock = threading.Lock()
        self._latencies_ms: List[float] = []
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.port = int(port)

    def _record_latency(self, elapsed_ms: float) -> None:
        with self._metrics_lock:
            self._latencies_ms.append(elapsed_ms)

    def latency_metrics(self) -> Dict[str, Any]:
        with self._metrics_lock:
            return compute_latency_percentiles(self._latencies_ms)

    def _run_mutating(self, fn: Any) -> Any:
        with self._write_lock:
            before_idx = self.engine.event_count()
            try:
                return fn()
            finally:
                new_events = self.engine.events_since(before_idx)
                if new_events:
                    self.ledger.append_events(new_events)

    def start(self) -> Tuple[str, int]:
        sidecar = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length <= 0:
                    return {}
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("Corps JSON objet attendu")
                return data

            def do_GET(self) -> None:  # noqa: N802
                t0 = time.perf_counter()
                try:
                    if self.path == "/health":
                        self._send_json(
                            200,
                            {
                                "status": "OK",
                                "host": sidecar.host,
                                "port": sidecar.port,
                                "signer_key_fingerprint": sidecar.engine.signer_key_fingerprint,
                                "signer_public_key_sec1": sidecar.engine.signer_public_key_sec1,
                                "events_count": sidecar.engine.event_count(),
                                "latency_metrics": sidecar.latency_metrics(),
                            },
                        )
                    elif self.path == "/audit/chain":
                        integrity = sidecar.ledger.verify_integrity(sidecar.engine.signer_public_key_sec1)
                        self._send_json(200, integrity)
                    elif self.path == "/audit/integrity":
                        ledger_status = sidecar.ledger.verify_integrity(sidecar.engine.signer_public_key_sec1)
                        report = evaluate_network_integrity(
                            sidecar.repo_dir,
                            ledger_status=ledger_status,
                            human_public_chain=sidecar.human_public_chain,
                            pki_verifier=sidecar.pki_verifier,
                        )
                        self._send_json(200, report)
                    else:
                        self._send_json(404, {"error": "NOT_FOUND", "path": self.path})
                finally:
                    sidecar._record_latency((time.perf_counter() - t0) * 1000.0)

            def do_POST(self) -> None:  # noqa: N802
                t0 = time.perf_counter()
                try:
                    body = self._read_json()
                    if self.path == "/proofs":
                        proof = ProofRecord(
                            proof_id=str(body["proof_id"]),
                            authority=AuthorityLevel[str(body["authority"]).upper()]
                            if isinstance(body["authority"], str)
                            else AuthorityLevel(int(body["authority"])),
                            admissible=bool(body.get("admissible", True)),
                            bound_subjects=frozenset(str(s) for s in body.get("bound_subjects", [])),
                            provenance=dict(body.get("provenance", {})),
                            derived_from_subject_id=body.get("derived_from_subject_id"),
                        )
                        sidecar._run_mutating(
                            lambda: sidecar.engine.register_proof(
                                proof,
                                producer=str(body.get("producer", "sidecar.http")),
                                mechanism="http_post_proofs",
                            )
                        )
                        self._send_json(201, {"status": "REGISTERED", "proof_id": proof.proof_id})

                    elif self.path == "/proofs/signed":
                        if sidecar.pki_verifier is None:
                            raise PKIValidationError("PKI non configurée sur le sidecar.", reason="PKI_NOT_CONFIGURED")
                        envelope = SignedProofEnvelope.from_dict(body)
                        leaf, payload = sidecar.pki_verifier.verify_signed_proof(envelope)
                        prov = {str(k): str(v) for k, v in dict(payload.get("provenance", {})).items()}
                        prov.update(
                            {
                                "signer_cert_id": leaf.cert_id,
                                "signer_subject_id": leaf.subject_id,
                                "signer_role": leaf.subject_role,
                                "signer_key_fingerprint": leaf.key_fingerprint,
                            }
                        )
                        auth_raw = payload["authority"]
                        proof = ProofRecord(
                            proof_id=str(payload["proof_id"]),
                            authority=AuthorityLevel[str(auth_raw).upper()]
                            if isinstance(auth_raw, str)
                            else AuthorityLevel(int(auth_raw)),
                            admissible=bool(payload.get("admissible", True)),
                            bound_subjects=frozenset(str(s) for s in payload.get("bound_subjects", [])),
                            provenance=prov,
                            derived_from_subject_id=payload.get("derived_from_subject_id"),
                        )

                        def _register_signed() -> None:
                            sidecar.engine.register_proof(
                                proof,
                                producer=f"pki:{leaf.subject_id}",
                                mechanism="http_post_proofs_signed",
                            )
                            sidecar._proofs_by_cert_id.setdefault(leaf.cert_id, []).append(proof.proof_id)

                        sidecar._run_mutating(_register_signed)
                        self._send_json(
                            201,
                            {
                                "status": "SIGNED_PROOF_REGISTERED",
                                "proof_id": proof.proof_id,
                                "signer_cert_id": leaf.cert_id,
                            },
                        )

                    elif self.path == "/pki/crl":
                        if sidecar.pki_verifier is None:
                            raise PKIValidationError("PKI non configurée sur le sidecar.", reason="PKI_NOT_CONFIGURED")
                        crl = SignedRevocationList.from_dict(body)

                        def _apply_crl_and_retract() -> Tuple[List[str], List[str], int]:
                            newly_revoked = sorted(sidecar.pki_verifier.apply_crl(crl))
                            auto_revoked: List[str] = []
                            retracted_cnt = 0
                            for cid in newly_revoked:
                                for pid in sidecar._proofs_by_cert_id.get(cid, []):
                                    if sidecar.engine.get_proof(pid) is not None:
                                        emitted = sidecar.engine.revoke_proof(
                                            pid,
                                            producer=f"pki.crl.{crl.crl_seq}",
                                            mechanism="http_post_pki_crl",
                                        )
                                        auto_revoked.append(pid)
                                        retracted_cnt += len(emitted)
                            return newly_revoked, auto_revoked, retracted_cnt

                        revoked_certs, auto_proofs, retracted_cnt = sidecar._run_mutating(_apply_crl_and_retract)
                        self._send_json(
                            200,
                            {
                                "status": "CRL_APPLIED",
                                "crl_seq": crl.crl_seq,
                                "newly_revoked_certs": revoked_certs,
                                "auto_revoked_proofs": auto_proofs,
                                "retracted_events": retracted_cnt,
                            },
                        )

                    elif self.path == "/conclusions":
                        rec = sidecar._run_mutating(
                            lambda: sidecar.engine.create_conclusion(
                                subject_id=str(body["subject_id"]),
                                required_proof_ids=list(body.get("required_proof_ids", [])),
                                supersedes_id=body.get("supersedes_id"),
                            )
                        )
                        self._send_json(
                            201,
                            {
                                "status": "CREATED",
                                "subject_id": rec.subject_id,
                                "state": rec.state.value,
                                "current_authority": int(rec.current_authority),
                            },
                        )

                    elif self.path == "/transitions":
                        req_auth_raw = body.get("requested_authority")
                        req_auth = (
                            None
                            if req_auth_raw is None
                            else (
                                AuthorityLevel[str(req_auth_raw).upper()]
                                if isinstance(req_auth_raw, str)
                                else AuthorityLevel(int(req_auth_raw))
                            )
                        )
                        rec = sidecar._run_mutating(
                            lambda: sidecar.engine.transition(
                                subject_id=str(body["subject_id"]),
                                target_state=DecisionState(str(body["target_state"])),
                                requested_authority=req_auth,
                                producer=str(body.get("producer", "sidecar.http")),
                                mechanism="http_post_transitions",
                            )
                        )
                        self._send_json(
                            200,
                            {
                                "status": "TRANSITIONED",
                                "subject_id": rec.subject_id,
                                "state": rec.state.value,
                                "current_authority": int(rec.current_authority),
                            },
                        )

                    elif self.path == "/proofs/revoke":
                        emitted = sidecar._run_mutating(
                            lambda: sidecar.engine.revoke_proof(
                                proof_id=str(body["proof_id"]),
                                producer=str(body.get("producer", "sidecar.http")),
                                mechanism="http_post_revoke",
                            )
                        )
                        self._send_json(200, {"status": "REVOKED", "retracted_events": len(emitted)})

                    elif self.path == "/proofs/degrade":
                        new_auth_raw = body["new_authority"]
                        new_auth = (
                            AuthorityLevel[str(new_auth_raw).upper()]
                            if isinstance(new_auth_raw, str)
                            else AuthorityLevel(int(new_auth_raw))
                        )
                        emitted = sidecar._run_mutating(
                            lambda: sidecar.engine.degrade_proof(
                                proof_id=str(body["proof_id"]),
                                new_authority=new_auth,
                                producer=str(body.get("producer", "sidecar.http")),
                                mechanism="http_post_degrade",
                            )
                        )
                        self._send_json(200, {"status": "DEGRADED", "retracted_events": len(emitted)})

                    elif self.path == "/verify-event":
                        # Vérification cryptographique sans état (aucun verrou d'écriture)
                        ev = body["event"]
                        expected_pub = str(
                            body.get("expected_public_key_sec1")
                            or sidecar.engine.signer_public_key_sec1
                            or ""
                        )
                        ev_hash = verify_event_strict(ev, expected_pub)
                        self._send_json(200, {"valid": True, "event_sha256": ev_hash})

                    else:
                        self._send_json(404, {"error": "NOT_FOUND", "path": self.path})

                except AuthorityOriginBreach as err:
                    self._send_json(403, {"error": err.code, "reason": err.reason, "message": str(err)})
                except PKIValidationError as err:
                    self._send_json(403, {"error": err.code, "reason": err.reason, "message": str(err)})
                except CryptographicIntegrityError as err:
                    self._send_json(403, {"valid": False, "error": err.code, "reason": err.reason, "message": str(err)})
                except InvalidStateTransition as err:
                    self._send_json(409, {"error": err.code, "message": str(err)})
                except KeyError as err:
                    self._send_json(404, {"error": "NOT_FOUND", "message": str(err)})
                except (ValueError, json.JSONDecodeError) as err:
                    self._send_json(400, {"error": "BAD_REQUEST", "message": str(err)})
                finally:
                    sidecar._record_latency((time.perf_counter() - t0) * 1000.0)

        self._httpd = ThreadingHTTPServer((self.host, self.port), _Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.host, self.port

    def shutdown(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None
        self.ledger.close()
