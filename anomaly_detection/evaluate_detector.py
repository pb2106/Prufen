"""
anomaly_detection/evaluate_detector.py

Evaluates Isolation Forest (trained ONLY on benign traffic) against a
conventional sliding-window rate-limiting baseline (req_rate_per_min > threshold).
Outputs full metrics (precision, recall, F1, FPR, ROC-AUC, confusion matrix,
runtime) to experiments/results/anomaly_detection_results.json.
"""
import json
import time
from pathlib import Path
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from generate_dataset import generate_dataset, OUTPUT_PATH as DATASET_PATH, SEED

RESULTS_PATH = Path(__file__).resolve().parent.parent / "experiments" / "results" / "anomaly_detection_results.json"


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, scores: np.ndarray = None) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    res = {
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall_tpr": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(fpr, 4),
    }
    if scores is not None:
        res["roc_auc"] = round(float(roc_auc_score(y_true, scores)), 4)
    return res


def run_evaluation():
    if not DATASET_PATH.exists():
        data = generate_dataset()
    else:
        with open(DATASET_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)

    X = np.array(data["X"], dtype=float)
    y = np.array(data["y"], dtype=int)

    # Split into train (only benign samples used to fit Isolation Forest) and test
    X_benign = X[y == 0]
    X_attack = X[y == 1]

    Xb_train, Xb_test = train_test_split(X_benign, test_size=0.30, random_state=SEED)
    Xa_train, Xa_test = train_test_split(X_attack, test_size=0.30, random_state=SEED)

    X_test = np.vstack([Xb_test, Xa_test])
    y_test = np.concatenate([np.zeros(len(Xb_test), dtype=int), np.ones(len(Xa_test), dtype=int)])

    # 1. Isolation Forest (unsupervised, fit on benign training set)
    t0 = time.perf_counter()
    clf = IsolationForest(
        n_estimators=200,
        contamination=0.02,
        random_state=SEED,
        n_jobs=-1,
    )
    clf.fit(Xb_train)
    train_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    raw_pred = clf.predict(X_test)  # 1 = inlier, -1 = outlier
    y_pred_if = (raw_pred == -1).astype(int)
    # Higher anomaly score => more anomalous
    anomaly_scores = -clf.decision_function(X_test)
    infer_ms = (time.perf_counter() - t1) * 1000.0

    if_metrics = compute_metrics(y_test, y_pred_if, anomaly_scores)
    if_metrics["train_time_ms"] = round(train_ms, 3)
    if_metrics["inference_time_ms"] = round(infer_ms, 3)
    if_metrics["per_sample_us"] = round((infer_ms * 1000.0) / len(X_test), 3)

    # 2. Conventional Rate-Limiting Baseline (req_rate_per_min > 40)
    rate_threshold = 40.0
    req_rates = X_test[:, 0]
    y_pred_rl = (req_rates > rate_threshold).astype(int)
    rl_metrics = compute_metrics(y_test, y_pred_rl, req_rates)
    rl_metrics["threshold_req_per_min"] = rate_threshold

    results = {
        "seed": SEED,
        "features": data["feature_names"],
        "privacy_scope": {
            "collected": ["aggregate_window_rates", "error_ratios", "nonce_reuse_counts", "source_ip_entropy"],
            "not_collected": ["user_id", "sk", "Huser", "dob", "nullifier_hash"],
            "residual_observable": "Verifier backend still observes request timestamps and network IP entropy.",
        },
        "split": {
            "train_benign": len(Xb_train),
            "test_benign": len(Xb_test),
            "test_attack": len(Xa_test),
        },
        "isolation_forest": if_metrics,
        "rate_limiter_baseline": rl_metrics,
    }

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(RESULTS_PATH, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print(json.dumps(results, indent=2))
    return results


if __name__ == "__main__":
    run_evaluation()
