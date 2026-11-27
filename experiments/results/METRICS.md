# Prüfen — Experimental & Security Metrics

All metrics below were measured directly on the revised Prüfen implementation (`circom 2.2.3`, `snarkjs 0.7.2`, `Node v22.23.2`, `Python 3.13.5`, Linux `x64`).

---

## 1. Circuit Parameters (`circuits/age_verify.circom`)
- **Curve / Proof System**: BN128 / Groth16 (`pot14` trusted setup)
- **Total Constraints**: `10,499` (`8,588` non-linear, `1,911` linear)
- **Wires / Labels**: `10,450` wires / `24,818` labels
- **Private Inputs (`8`)**: `sk`, `Huser`, `birthYear`, `birthMonth`, `birthDay`, `R8x`, `R8y`, `S`
- **Public Inputs (`8`)**: `verifierId`, `nonce`, `currentYear`, `currentMonth`, `currentDay`, `minAge`, `Ax`, `Ay`
- **Public Outputs (`2`)**: `verified`, `nullifier`

---

## 2. ZK Proving & Verification Performance (`n = 30`, 5 warm-up runs)
Source: `experiments/results/zk_benchmarks.json`

| Metric | Cold Start | Min | Median | Mean | Std | p95 | p99 | Max |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Proving (`fullProve`)** | `1352.563 ms` | `903.130 ms` | `1163.182 ms` | `1177.650 ms` | `227.569 ms` | `1619.339 ms` | `1669.616 ms` | `1669.616 ms` |
| **Verification (`verify`)** | — | `14.380 ms` | `23.872 ms` | `23.769 ms` | `6.416 ms` | `37.743 ms` | `38.192 ms` | `38.192 ms` |

- **Proof Size (JSON)**: `722 B` (`proof`) + `282 B` (`publicSignals`) = **`1,004 B`** total
- **Proof Size (Groth16 BN128 Binary)**: `128 B` compressed / `256 B` uncompressed
- **Peak RSS Memory**: `537.99 MB`

---

## 3. Same-Machine Baseline Benchmarks (`n = 100`)
Source: `experiments/results/baseline_benchmarks.json`

| Operation | Median | Mean | Std | p95 | p99 | Payload Size |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **RS256 JWT Sign** | `45.3293 ms` | `45.9224 ms` | `3.0395 ms` | `48.7528 ms` | `72.3307 ms` | `490.7 B` |
| **RS256 JWT Verify** | `0.1499 ms` | `0.1623 ms` | `0.0456 ms` | `0.2448 ms` | `0.5268 ms` | `490.7 B` |
| **SQLite Nullifier Insert** | `0.0056 ms` | `0.0061 ms` | `0.0025 ms` | `0.0093 ms` | `0.0277 ms` | — |

---

## 4. Anomaly Detection Evaluation (`seed = 42`)
Source: `experiments/results/anomaly_detection_results.json`
- **Dataset Split**: `1,400` benign training samples; `600` benign + `300` attack test samples (normal, burst, invalid-proof flood, replay attack, and low-rate distributed probing).
- **Features**: `req_rate_per_min`, `invalid_proof_ratio`, `replay_attempt_ratio`, `nonce_reuse_count`, `unique_src_entropy`, `inter_arrival_cv`.

| Model | Precision | Recall (TPR) | F1 | FPR | ROC-AUC | Confusion Matrix (`TN / FP / FN / TP`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Isolation Forest** | `0.9615` | `1.0000` | `0.9804` | `0.0200` | `1.0000` | `588 / 12 / 0 / 300` |
| **Rate Limiter (`> 40 req/min`)** | `0.4839` | `0.2500` | `0.3297` | `0.1333` | `0.7121` | `520 / 80 / 225 / 75` |

- **Isolation Forest Runtime**: `505.415 ms` training, `76.159 ms` batch inference (`84.621 µs/sample`).
- **Privacy Scope**: No `user_id`, `sk`, `Huser`, `dob`, or `nullifier_hash` is collected; verifier backend still observes request timestamps and network IP entropy.

---

## 5. Automated Test Results

| Suite | Scope | Passed / Total |
| :--- | :--- | :---: |
| **Suite A (`tests/test_circuit.js`)** | Private `Huser`, cross-verifier unlinkability, old-circuit rejection, nullifier determinism/independence, birthday & Feb 29 leap/non-leap boundaries, invalid calendar dates, `minAge` bounds, field overflow | **35 / 35** |
| **Suites B–E + Backend + OWASP + Issuance (`pytest`)** | `test_backend.py`, `test_owasp.py`, `test_verifier_security.py`, `test_privacy.py`, `test_ai_agent.py`, `test_issuance_pipeline.py` | **82 / 82** |
