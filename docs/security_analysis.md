# Prüfen Security Analysis (Revised Protocol)

## 1. Epistemic Classification of Claims
- **Assumptions**:
  1. *Groth16 Knowledge Soundness & Zero-Knowledge* over BN128 under the generic group / algebraic group model and trusted setup ceremony.
  2. *EdDSA-Poseidon UF-CMA* unforgeability over BabyJubJub (`circomlibjs`).
  3. *Poseidon Collision Resistance* over $\mathbb{F}_r$.
  4. *Nullifier Pseudorandomness (PRF Assumption)*: $\text{Poseidon}(D_N, sk, \text{verifierId}, \text{nonce})$ is modeled as a pseudorandom function keyed by $sk$ with explicit domain separation $D_N = 1901$. Collision resistance alone does *not* imply PRF security; PRF behavior is an explicit modeling assumption on domain-separated Poseidon.
  5. *RSA-2048 (`RS256`)* existential unforgeability for signed verifier requests.
- **Established Theorems (Under Stated Assumptions)**:
  - Soundness / Attribute Unforgeability, Request Binding, and Single-Use Replay Prevention.
- **Symbolic Machine-Checked Analysis**:
  - ProVerif model in `formal/protocol_model/prufen.pv` modeling Issuer, Holder, Verifier, and Dolev-Yao network attacker (models the abstract protocol, not the R1CS arithmetic or SQLite implementation).
- **Experimental Evidence**:
  - 35 circuit tests (`tests/test_circuit.js`) + 82 Python security/backend/AI/issuance tests (`tests/`).

## 2. Revised Unlinkability Analysis (Private `Huser`)
In the prior design, $H_{\text{user}} = \text{Poseidon}(sk)$ was a public input, allowing trivial cross-verifier linking. In the revised circuit:
- $H_{\text{user}}$ is a **private input** constrained internally (`Huser === Poseidon(sk)`).
- Public outputs are `(verified=1, nullifier)` and public inputs are `(verifierId, nonce, currentDate, minAge, Ax, Ay)`.
- Given two valid presentations $\pi_1, \pi_2$ from the same holder:
  - Under Groth16 zero-knowledge, $\pi_1, \pi_2$ reveal nothing about $(sk, H_{\text{user}}, \text{DOB}, R8, S)$ beyond the public signals.
  - Under the domain-separated Poseidon PRF assumption on $\text{Poseidon}(D_N, sk, \text{verifierId}, \text{nonce})$, distinct $(\text{verifierId}, \text{nonce})$ pairs yield computationally indistinguishable nullifiers.
  - **What remains linkable**: Presentations share the public issuer key `(Ax, Ay)`, `currentDate`, and `minAge` (defining the anonymity set of all holders certified by that issuer satisfying `minAge` on `currentDate`), as well as out-of-band network metadata (IP address, timing).

## 3. Scoped AI-Agent Confidentiality Theorem
Given that the AI verifier agent receives **only** the Groth16 proof $\pi$ and approved public signals `(verified, nullifier, verifierId, nonce, currentDate, minAge, Ax, Ay)` — and has no access to wallet APIs, prior conversation history containing PII, logs, or external side channels — the cryptographic presentation does not disclose the underlying DOB beyond the public predicate `age >= minAge` and disclosed metadata. This guarantee does *not* cover out-of-band PII leakage through other connected tools, logs, or user prompts.
