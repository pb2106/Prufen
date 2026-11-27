# Prüfen Revised Protocol Specification

## 1. Cryptographic Primitives & Parameters
- **Curve / Proof System**: Groth16 over BN128 (`circom 2.2.3`, `snarkjs 0.7.2`, Powers of Tau `pot14`).
- **Hash Function**: Poseidon over $\mathbb{F}_r$ (`bn128` scalar field).
- **Signature Schemes**:
  - **Issuer**: BabyJubJub EdDSA-Poseidon (`circomlibjs` / `EdDSAPoseidonVerifier`).
  - **Verifier Request**: RSA-2048 (`RS256`) over canonical JSON request payloads.
- **Domain Separation**: Nullifier domain constant $D_N = 1901 \in \mathbb{F}_r$.

## 2. Circuit Public & Private Signals (`circuits/age_verify.circom`)
- **Private Inputs (8)**: `sk`, `Huser`, `birthYear`, `birthMonth`, `birthDay`, `R8x`, `R8y`, `S`.
- **Public Inputs (8)**: `verifierId`, `nonce`, `currentYear`, `currentMonth`, `currentDay`, `minAge`, `Ax`, `Ay`.
- **Public Outputs (2)**: `verified` ($\in \{1\}$), `nullifier` ($= \text{Poseidon}(D_N, sk, \text{verifierId}, \text{nonce})$).
- **Constraint Count**: 10,499 total (8,588 non-linear, 1,911 linear).

## 3. Protocol Phases
1. **Setup**: Trusted setup generates proving key `age_verify_final.zkey` and verification key `verification_key.json`.
2. **Issuer Key Generation**: Issuer generates BabyJubJub keypair `(skI, (Ax, Ay))` and publishes `(Ax, Ay)`.
3. **Credential Issuance**:
   - Holder generates local secret `sk` and private commitment $H_{\text{user}} = \text{Poseidon}(sk)$.
   - Holder computes credential message $M = \text{Poseidon}(\text{birthYear}, \text{birthMonth}, \text{birthDay}, H_{\text{user}})$ and submits $M$ (with out-of-band identity/DOB verification via `issuer/issuance_pipeline.py`) to Issuer.
   - Issuer signs $M$ with EdDSA-Poseidon and returns `(R8x, R8y, S, Ax, Ay)`.
4. **Signed Verifier Request**:
   - Verifier creates a request with `(proof_request_id, verifier_id, verifier_id_fe, min_age, nonce, expires_at, issued_at)` signed with `request_signature`.
   - Wallet validates `request_signature`, expiration, and `verifier_id_fe` before proving.
5. **Proof Generation (Client-Side)**:
   - Wallet runs `snarkjs.groth16.fullProve` locally. `sk`, `Huser`, and DOB never leave the device.
   - Leap-day policy: Feb 29 births qualify on Feb 29 in leap years and on March 1 in non-leap years.
6. **Deterministic Verification & Replay Prevention**:
   - Code-enforced verifier (`backend/routers/proof_requests_router.py`) checks:
     1. Request exists, `status == "pending"`, and `now <= expires_at`.
     2. `public_signals` has 10 valid integers: `[verified, nullifier, verifierId, nonce, currentYear, currentMonth, currentDay, minAge, Ax, Ay]`.
     3. `verified == 1`, `verifierId == H_F(verifier_id)`, `nonce == request.nonce`, `minAge == request.min_age`, date matches server UTC date, and `(Ax, Ay)` matches trusted issuer key.
     4. `snarkjs.groth16.verify` returns `true`.
     5. Atomic SQL update (`status='pending' -> 'approved'`) and unique insertion into `nullifier_registry`.

## 4. Credential Lifecycle & Revocation Scope
Prüfen is a prototype for attribute verification using **non-revocable credentials**. Revocation and full credential lifecycle management (e.g., accumulator/Merkle non-revocation proofs, key rotation ceremonies) are outside the evaluated implementation and are not claimed as implemented features.
