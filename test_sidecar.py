"""Tests unitaires et concurrentiels du sidecar HTTP loopback supela_sidecar.py."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
import json
from pathlib import Path
import tempfile
import unittest
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple

from supela_sidecar import SupelaSidecarServer


_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_json(url: str, payload: Dict[str, Any] | None = None, method: str = "POST") -> Tuple[int, Dict[str, Any]]:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _DIRECT_OPENER.open(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        with err:
            return err.code, json.loads(err.read().decode("utf-8"))


class TestSupelaSidecar(unittest.TestCase):
    """Vérifie l'isolation loopback, la sérialisation WAL, les rejets HTTP et la concurrence."""

    def test_non_loopback_host_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(ValueError):
                SupelaSidecarServer(db_path=Path(tmpdir) / "bad.sqlite3", host="0.0.0.0", port=0)

    def test_nominal_adversarial_and_stateless_verify_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "sidecar_test.sqlite3"
            server = SupelaSidecarServer(db_path=db_path, host="127.0.0.1", port=0)
            host, port = server.start()
            base = f"http://{host}:{port}"
            try:
                c1, _ = _http_json(f"{base}/proofs", {"proof_id": "P1", "authority": "RATIFIEE", "bound_subjects": ["C1"]})
                self.assertEqual(c1, 201)
                c2, _ = _http_json(f"{base}/conclusions", {"subject_id": "C1", "required_proof_ids": ["P1"]})
                self.assertEqual(c2, 201)

                # Saut direct PROPOSEE -> RATIFIEE interdit (409 INVALID_STATE_TRANSITION)
                c_jump, r_jump = _http_json(
                    f"{base}/transitions",
                    {"subject_id": "C1", "target_state": "RATIFIEE", "requested_authority": "RATIFIEE"},
                )
                self.assertEqual(c_jump, 409)
                self.assertEqual(r_jump["error"], "INVALID_STATE_TRANSITION")

                # Chemin nominal jusqu'à RATIFIEE
                self.assertEqual(_http_json(f"{base}/transitions", {"subject_id": "C1", "target_state": "EVALUEE"})[0], 200)
                self.assertEqual(
                    _http_json(f"{base}/transitions", {"subject_id": "C1", "target_state": "AUTORISEE", "requested_authority": "TESTEE"})[0],
                    200,
                )
                self.assertEqual(
                    _http_json(f"{base}/transitions", {"subject_id": "C1", "target_state": "RATIFIEE", "requested_authority": "RATIFIEE"})[0],
                    200,
                )

                # Révocation AUTH-02 -> rétraction vers SUSPENDUE
                c_rev, r_rev = _http_json(f"{base}/proofs/revoke", {"proof_id": "P1"})
                self.assertEqual(c_rev, 200)
                self.assertEqual(r_rev["retracted_events"], 1)

                # Vérification stateless /verify-event (valide puis altérée -> 403)
                ev_valid = copy.deepcopy(server.engine.events[0])
                c_ok, r_ok = _http_json(f"{base}/verify-event", {"event": ev_valid})
                self.assertEqual(c_ok, 200)
                self.assertTrue(r_ok["valid"])

                ev_tampered = copy.deepcopy(ev_valid)
                ev_tampered["reason"] = "TAMPERED"
                c_bad, r_bad = _http_json(f"{base}/verify-event", {"event": ev_tampered})
                self.assertEqual(c_bad, 403)
                self.assertEqual(r_bad["error"], "CRYPTOGRAPHIC_INTEGRITY_ERROR")

                c_chain, chain = _http_json(f"{base}/audit/chain", payload=None, method="GET")
                self.assertEqual(c_chain, 200)
                self.assertTrue(chain["chain_valid"])
                self.assertTrue(chain["signatures_valid"])
                self.assertFalse(chain["split_brain_detected"])
            finally:
                server.shutdown()

    def test_concurrent_http_writes_preserve_linear_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "concurrent.sqlite3"
            server = SupelaSidecarServer(db_path=db_path, host="127.0.0.1", port=0)
            host, port = server.start()
            base = f"http://{host}:{port}"
            try:
                def _worker(wid: int) -> int:
                    errs = 0
                    for idx in range(2):
                        sid = f"C_{wid}_{idx}"
                        pid = f"P_{wid}_{idx}"
                        if _http_json(f"{base}/proofs", {"proof_id": pid, "authority": 4, "bound_subjects": [sid]})[0] != 201:
                            errs += 1
                        if _http_json(f"{base}/conclusions", {"subject_id": sid, "required_proof_ids": [pid]})[0] != 201:
                            errs += 1
                        if _http_json(f"{base}/transitions", {"subject_id": sid, "target_state": "EVALUEE"})[0] != 200:
                            errs += 1
                        if _http_json(f"{base}/transitions", {"subject_id": sid, "target_state": "AUTORISEE", "requested_authority": 3})[0] != 200:
                            errs += 1
                    return errs

                with ThreadPoolExecutor(max_workers=8) as pool:
                    results = list(pool.map(_worker, range(8)))
                self.assertEqual(sum(results), 0)

                _, chain = _http_json(f"{base}/audit/chain", payload=None, method="GET")
                self.assertEqual(chain["events_count"], 48)
                self.assertTrue(chain["chain_valid"])
                self.assertTrue(chain["signatures_valid"])
                self.assertFalse(chain["split_brain_detected"])
            finally:
                server.shutdown()


if __name__ == "__main__":
    unittest.main()
