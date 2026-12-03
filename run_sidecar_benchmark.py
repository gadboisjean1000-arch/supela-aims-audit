"""Banc de charge HTTP concurrentiel pour supela_sidecar.py (latences p50/p95/p99 et zéro split-brain)."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import tempfile
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Tuple

from supela_sidecar import SupelaSidecarServer, compute_latency_percentiles

BASE_DIR = Path(__file__).resolve().parent
REPORT_PATH = BASE_DIR / "sidecar_benchmark_report.json"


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
            raw = err.read().decode("utf-8")
            return err.code, json.loads(raw)


def run_benchmark(num_threads: int = 8, workflows_per_thread: int = 3) -> Dict[str, Any]:
    """Lance le sidecar loopback, injecte des workflows concurrents (8 threads x 15 req = 120 req) et vérifie WAL."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "bench_sidecar.sqlite3"
        server = SupelaSidecarServer(db_path=db_path, host="127.0.0.1", port=0)
        host, port = server.start()
        base_url = f"http://{host}:{port}"

        client_latencies_ms: List[float] = []
        expected_rejections_403 = 0
        unexpected_errors = 0

        try:
            # Pré-chargement d'un événement signé valide pour test stateless /verify-event
            _http_json(
                f"{base_url}/proofs",
                {"proof_id": "P_SEED", "authority": 4, "bound_subjects": ["C_SEED"]},
            )
            seed_events = server.engine.events
            valid_event = seed_events[0]

            def _worker(worker_id: int) -> Tuple[List[float], int, int]:
                lats: List[float] = []
                rej_403 = 0
                err_cnt = 0
                for wf in range(workflows_per_thread):
                    sid = f"C_W{worker_id}_{wf}"
                    pid = f"P_W{worker_id}_{wf}"
                    steps = [
                        ("POST", "/proofs", {"proof_id": pid, "authority": 3, "bound_subjects": [sid]}, 201),
                        ("POST", "/conclusions", {"subject_id": sid, "required_proof_ids": [pid]}, 201),
                        ("POST", "/transitions", {"subject_id": sid, "target_state": "EVALUEE"}, 200),
                        # Requête adversariale AUTH-01 : TESTEE ne peut pas passer RATIFIEE -> 403 attendu
                        ("POST", "/transitions", {"subject_id": sid, "target_state": "AUTORISEE", "requested_authority": 4}, 403),
                        # Vérification stateless P-256 sans verrou
                        ("POST", "/verify-event", {"event": valid_event}, 200),
                    ]
                    for meth, path, payload, expected_code in steps:
                        t0 = time.perf_counter()
                        code, _ = _http_json(f"{base_url}{path}", payload=payload, method=meth)
                        lats.append((time.perf_counter() - t0) * 1000.0)
                        if code == 403 and expected_code == 403:
                            rej_403 += 1
                        elif code != expected_code:
                            err_cnt += 1
                return lats, rej_403, err_cnt

            t_start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=num_threads) as pool:
                futures = [pool.submit(_worker, wid) for wid in range(num_threads)]
                for fut in futures:
                    lats, rej, errs = fut.result()
                    client_latencies_ms.extend(lats)
                    expected_rejections_403 += rej
                    unexpected_errors += errs
            total_wall_s = round(time.perf_counter() - t_start, 3)

            _, chain_status = _http_json(f"{base_url}/audit/chain", payload=None, method="GET")
            server_metrics = server.latency_metrics()
            client_metrics = compute_latency_percentiles(client_latencies_ms)

            report: Dict[str, Any] = {
                "status": (
                    "PASS"
                    if (
                        unexpected_errors == 0
                        and chain_status["chain_valid"]
                        and chain_status["signatures_valid"]
                        and not chain_status["split_brain_detected"]
                    )
                    else "FAIL"
                ),
                "host": host,
                "port": port,
                "concurrent_threads": num_threads,
                "total_requests": len(client_latencies_ms),
                "total_wall_seconds": total_wall_s,
                "expected_rejections_403": expected_rejections_403,
                "unexpected_errors": unexpected_errors,
                "client_latency_ms": client_metrics,
                "server_latency_ms": server_metrics,
                "events_persisted": chain_status["events_count"],
                "chain_valid": chain_status["chain_valid"],
                "signatures_valid": chain_status["signatures_valid"],
                "split_brain_detected": chain_status["split_brain_detected"],
                "merkle_root": chain_status["merkle_root"],
            }
            return report
        finally:
            server.shutdown()


def main() -> int:
    report = run_benchmark(num_threads=8, workflows_per_thread=3)
    REPORT_PATH.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
