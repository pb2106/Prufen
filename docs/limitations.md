# Prüfen Explicit Limitations

1. **Issuer Trust**: A compromised or malicious issuer can sign arbitrary commitments for non-existent or false dates of birth.
2. **Trusted Setup**: Groth16 over BN128 requires a circuit-specific Phase 2 setup ceremony (`pot14` + `age_verify_final.zkey`). Compromise of all ceremony participants' toxic waste would allow forging proofs.
3. **Non-Revocable Credentials**: Revocation and full credential lifecycle management are outside the evaluated implementation. Issued credentials remain valid until natural expiration or key rotation.
4. **Device Compromise**: Compromise of the holder's wallet exposes `sk` and stored DOB.
5. **Network Metadata Correlation**: IP addresses, request timing, and TLS metadata are not anonymized by the ZK layer; anonymous transport (e.g., Tor/mixnets) is out of scope.
6. **AI Issuance Scope**: `issuer/issuance_pipeline.py` implements and evaluates deterministic field, calendar, MRZ checksum, and threshold checks; deepfake detection and biometric liveness CNNs are not implemented or claimed.
7. **Anomaly Detector Scope**: Evaluated on a reproducible synthetic traffic dataset (`anomaly_detection/generate_dataset.py`) rather than production internet traffic.
8. **Mobile Performance**: Android WebView prover (`ZkProver.kt`) is updated to the revised circuit inputs, while all 100-iteration performance benchmarks were measured on the Linux x86_64 host environment.
