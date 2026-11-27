# Prüfen Threat Model Matrix

| Threat | Capability | Defended? | Mechanism | Residual Risk | Verification Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Network attacker** | Intercept / modify traffic | Yes | TLS + RSA request signatures + ZK proof-to-request binding | Endpoint compromise | Tested (Suite B) & ProVerif |
| **Malicious holder** | Forge attribute / invalid DOB | Yes (conditionally) | Issuer EdDSA-Poseidon signature + Groth16 circuit + calendar range constraints | Malicious issuer | Tested (Suite A) |
| **Replay attacker** | Reuse proof or nonce | Yes | Nonce-bound nullifier + atomic DB status transition + unique nullifier index | Database failure | Tested (Suite B & D) & ProVerif |
| **Colluding verifiers** | Correlate presentations | Partially | Private `Huser` + verifier/nonce-scoped nullifiers | Network/timing metadata | Tested (Suite A & C) & Analyzed |
| **Malicious verifier** | Request arbitrary proof / substitute | Partially | Signed requests + wallet validation + consent UI | Compromised trusted verifier | Tested (Suite B) |
| **Compromised wallet** | Access `sk` / DOB | No | Out of scope (device security assumption) | Secret theft | Analyzed |
| **Issuer compromise** | Issue false credentials | No | Out of scope (issuer key protection assumption) | False credentials | Analyzed |
| **Database attacker** | Modify replay registry | Partially | Unique constraints + audit log | Full DB compromise | Tested (Suite D) |
| **AI prompt injection** | Bypass agent verification logic | Yes (architectural) | Deterministic `DeterministicAuthorizationGate` enforces code gate before action | Integration bugs | Tested (Suite E) |
| **Sybil / flood attacker** | Flood verification endpoint | Partially | Rate limiting + Isolation Forest anomaly detector | Low-rate distributed bots | Evaluated (Phase 6) |
| **Metadata attacker** | Correlate IP / timing | No | Out of scope | Network-level correlation | Analyzed |
