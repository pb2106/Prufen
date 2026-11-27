"""
benchmarks/bench_baselines.py
Same-machine baseline comparison (Phase 8):
  - Conventional RS256 JWT issuance & verification
  - Nullifier DB insertion & lookup latency (SQLite indexed)
Outputs results to experiments/results/baseline_benchmarks.json.
"""
import json
import sqlite3
import statistics
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from jose import jwt  # noqa: E402
import crypto_utils  # noqa: E402

OUT_PATH = Path(__file__).resolve().parent.parent / "experiments" / "results" / "baseline_benchmarks.json"


def summarize(samples_ms):
    s = sorted(samples_ms)
    n = len(s)
    return {
        "n": n,
        "median_ms": round(statistics.median(s), 4),
        "mean_ms": round(statistics.mean(s), 4),
        "std_ms": round(statistics.stdev(s), 4) if n > 1 else 0.0,
        "p95_ms": round(s[min(n - 1, int(0.95 * n))], 4),
        "p99_ms": round(s[min(n - 1, int(0.99 * n))], 4),
    }


def main():
    iters = 100
    priv = crypto_utils.load_private_key_bytes(str(BACKEND_DIR / "keys" / "private_key.pem"))
    pub = crypto_utils.load_public_key(str(BACKEND_DIR / "keys" / "public_key.pem"))

    jwt_sign_ms = []
    jwt_verify_ms = []
    token_sizes = []

    for i in range(iters):
        payload = {
            "sub": f"user_{i}",
            "age_over_18": True,
            "nonce": str(i),
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        }
        t0 = time.perf_counter()
        tok = jwt.encode(payload, priv, algorithm="RS256")
        jwt_sign_ms.append((time.perf_counter() - t0) * 1000.0)
        token_sizes.append(len(tok.encode("utf-8")))

        t1 = time.perf_counter()
        jwt.decode(tok, pub, algorithms=["RS256"])
        jwt_verify_ms.append((time.perf_counter() - t1) * 1000.0)

    # SQLite nullifier insert + lookup latency
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE nullifiers (id INTEGER PRIMARY KEY, h TEXT UNIQUE, pid TEXT)")
    cur.execute("CREATE UNIQUE INDEX idx_h ON nullifiers(h)")

    db_insert_ms = []
    for i in range(iters):
        h = uuid.uuid4().hex
        t0 = time.perf_counter()
        cur.execute("INSERT INTO nullifiers (h, pid) VALUES (?, ?)", (h, f"pf_{i}"))
        conn.commit()
        db_insert_ms.append((time.perf_counter() - t0) * 1000.0)

    results = {
        "jwt_rs256_sign": summarize(jwt_sign_ms),
        "jwt_rs256_verify": summarize(jwt_verify_ms),
        "jwt_size_bytes": round(statistics.mean(token_sizes), 1),
        "sqlite_nullifier_insert": summarize(db_insert_ms),
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
