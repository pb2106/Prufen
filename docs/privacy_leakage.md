# Prüfen Revised Privacy Leakage Analysis

| Signal / Field | Who Sees It? | Stable Across Sessions? | Identifies Holder? | Links Sessions? | Necessary? | Cryptographically Protected? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `sk` (holder secret) | Holder wallet only | Yes (local) | Yes (secret) | No (never transmitted) | Yes | Local device storage |
| `Huser = Poseidon(sk)` | Holder & Issuer (at issuance) | Yes | Pseudonymous | **No** (private in proof; never sent to verifier) | Yes | Hidden by Groth16 ZK |
| `DOB` | Holder & Issuer (out-of-band KYC) | Yes | Quasi-identifier | **No** (never in proof/backend) | Yes | Hidden by Groth16 ZK |
| `nullifier` | Verifier & Backend | **No** (per-request nonce) | No | **No** (PRF over `sk, vid, nonce`) | Yes (replay) | Poseidon PRF assumption |
| `verifierId` | Verifier, Wallet, Backend | Per-verifier | No | No | Yes | Public input bound in circuit |
| `nonce` | Verifier, Wallet, Backend | **No** (single-use) | No | No | Yes | Public input bound in circuit |
| `Ax, Ay` (Issuer key) | Public | Yes | No (anonymity set) | Cohort only | Yes | Public input bound in circuit |
| `currentDate` | Verifier, Wallet, Backend | Daily | No | Cohort only | Yes | Public input bound in circuit |
| `minAge` | Verifier, Wallet, Backend | Per-policy | No | Cohort only | Yes | Public input bound in circuit |
| `IP / Timestamp` | Network / Backend | Session-level | Network metadata | **Yes (out of scope)** | Transport | TLS (network correlation out of scope) |
