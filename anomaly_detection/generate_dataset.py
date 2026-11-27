"""
anomaly_detection/generate_dataset.py

Generates a reproducible synthetic traffic dataset for evaluating Prüfen's
privacy-preserving anomaly detector against conventional rate limiting.

Privacy design:
  Features use ONLY aggregate per-window traffic statistics and verifier-level
  error counts — NO user IDs, NO holder commitments, NO DOBs, NO nullifiers.
"""
import json
from pathlib import Path
import numpy as np

SEED = 42
OUTPUT_PATH = Path(__file__).resolve().parent.parent / "experiments" / "datasets" / "traffic_dataset.json"

FEATURE_NAMES = [
    "req_rate_per_min",
    "invalid_proof_ratio",
    "replay_attempt_ratio",
    "nonce_reuse_count",
    "unique_src_entropy",
    "inter_arrival_cv",
]


def generate_dataset(n_benign: int = 2000, n_attack: int = 1000, seed: int = SEED) -> dict:
    rng = np.random.default_rng(seed)

    # Benign normal + legitimate burst traffic (label = 0)
    n_normal = int(n_benign * 0.85)
    n_burst = n_benign - n_normal

    normal = np.column_stack([
        rng.normal(12.0, 4.0, n_normal).clip(1, 30),       # req_rate_per_min
        rng.beta(1.2, 40.0, n_normal),                     # invalid_proof_ratio (~0.03)
        rng.beta(0.5, 80.0, n_normal),                     # replay_attempt_ratio (~0.006)
        rng.poisson(0.05, n_normal),                       # nonce_reuse_count
        rng.normal(3.2, 0.4, n_normal).clip(0.5, 5.0),     # unique_src_entropy
        rng.normal(1.0, 0.2, n_normal).clip(0.2, 2.5),     # inter_arrival_cv
    ])

    # Legitimate burst (e.g. concert/event): high req_rate, but low invalid/replay!
    burst = np.column_stack([
        rng.normal(55.0, 10.0, n_burst).clip(35, 90),
        rng.beta(1.5, 35.0, n_burst),
        rng.beta(0.5, 70.0, n_burst),
        rng.poisson(0.1, n_burst),
        rng.normal(4.1, 0.3, n_burst).clip(2.0, 5.0),
        rng.normal(0.9, 0.15, n_burst).clip(0.3, 2.0),
    ])

    # Attack scenarios (label = 1):
    # 1) Invalid-proof flood (25%)
    # 2) Replay / nonce-reuse attack (25%)
    # 3) Low-rate distributed invalid-proof probing (50%) — evades simple rate limits!
    n_flood = n_attack // 4
    n_replay = n_attack // 4
    n_low_dist = n_attack - n_flood - n_replay

    flood = np.column_stack([
        rng.normal(85.0, 15.0, n_flood).clip(45, 150),
        rng.uniform(0.65, 0.99, n_flood),
        rng.beta(2.0, 10.0, n_flood),
        rng.poisson(2.0, n_flood),
        rng.normal(1.2, 0.4, n_flood).clip(0.1, 2.5),
        rng.normal(0.25, 0.1, n_flood).clip(0.05, 0.6),
    ])

    replay = np.column_stack([
        rng.normal(25.0, 7.0, n_replay).clip(8, 50),
        rng.beta(2.0, 8.0, n_replay),
        rng.uniform(0.40, 0.95, n_replay),
        rng.poisson(6.0, n_replay).clip(2, 20),
        rng.normal(1.5, 0.4, n_replay).clip(0.2, 3.0),
        rng.normal(0.35, 0.12, n_replay).clip(0.05, 0.8),
    ])

    low_dist = np.column_stack([
        rng.normal(14.0, 4.0, n_low_dist).clip(4, 28),     # Looks like normal rate!
        rng.uniform(0.35, 0.80, n_low_dist),               # High invalid proof ratio
        rng.uniform(0.15, 0.55, n_low_dist),               # Elevated replay ratio
        rng.poisson(2.5, n_low_dist).clip(1, 10),
        rng.normal(4.3, 0.3, n_low_dist).clip(2.5, 5.5),   # Distributed IPs
        rng.normal(0.45, 0.15, n_low_dist).clip(0.1, 1.0),
    ])

    X = np.vstack([normal, burst, flood, replay, low_dist])
    y = np.concatenate([
        np.zeros(n_benign, dtype=int),
        np.ones(n_attack, dtype=int),
    ])
    scenarios = (
        ["normal"] * n_normal
        + ["burst"] * n_burst
        + ["invalid_proof_flood"] * n_flood
        + ["replay_attack"] * n_replay
        + ["low_rate_distributed"] * n_low_dist
    )

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "seed": seed,
        "feature_names": FEATURE_NAMES,
        "n_benign": n_benign,
        "n_attack": n_attack,
        "X": X.tolist(),
        "y": y.tolist(),
        "scenarios": scenarios,
    }
    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    return payload


if __name__ == "__main__":
    data = generate_dataset()
    print(f"Generated dataset: {len(data['y'])} samples -> {OUTPUT_PATH}")
