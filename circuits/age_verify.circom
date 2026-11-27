pragma circom 2.0.0;

include "./node_modules/circomlib/circuits/poseidon.circom";
include "./node_modules/circomlib/circuits/comparators.circom";
include "./node_modules/circomlib/circuits/bitify.circom";
include "./node_modules/circomlib/circuits/eddsaposeidon.circom";
include "./components/date_utils.circom";

/*
 * AgeVerify (Revised Protocol)
 *
 * Proves that a holder possesses an issuer-signed DOB credential bound to
 * their private holder commitment Huser = Poseidon(sk), satisfies the
 * birthday-aware minimum age predicate on the current date, and derives a
 * domain-separated, verifier- and nonce-scoped nullifier.
 *
 * Private inputs (prover only):
 *   sk                                — holder secret key
 *   Huser                             — private holder commitment = Poseidon(sk)
 *   birthYear, birthMonth, birthDay   — holder date of birth
 *   R8x, R8y, S                       — issuer EdDSA-Poseidon signature
 *
 * Public inputs (bound to verifier request & issuer):
 *   verifierId                        — field-encoded verifier identifier
 *   nonce                             — single-use request nonce (field element)
 *   currentYear, currentMonth, currentDay — current date context
 *   minAge                            — required minimum age
 *   Ax, Ay                            — trusted issuer BabyJubJub public key
 *
 * Public outputs:
 *   verified                          — 1 iff all constraints hold
 *   nullifier                         — Poseidon(DOMAIN_NULLIFIER, sk, verifierId, nonce)
 *
 * Leap-day policy:
 *   A holder born on February 29 satisfies the birthday check on February 29 in
 *   leap years and on March 1 in non-leap years (not February 28).
 */
template AgeVerify() {
    // ── Private inputs ────────────────────────────────────────────────────
    signal input sk;
    signal input Huser;
    signal input birthYear;
    signal input birthMonth;
    signal input birthDay;
    signal input R8x;
    signal input R8y;
    signal input S;

    // ── Public inputs ─────────────────────────────────────────────────────
    signal input verifierId;
    signal input nonce;
    signal input currentYear;
    signal input currentMonth;
    signal input currentDay;
    signal input minAge;
    signal input Ax;
    signal input Ay;

    // ── Public outputs ────────────────────────────────────────────────────
    signal output verified;
    signal output nullifier;

    // ── 1. Private holder commitment: Huser = Poseidon(sk) ────────────────
    component huserHasher = Poseidon(1);
    huserHasher.inputs[0] <== sk;
    Huser === huserHasher.out;

    // ── 2. Signed credential message & EdDSA-Poseidon verification ────────
    component credHasher = Poseidon(4);
    credHasher.inputs[0] <== birthYear;
    credHasher.inputs[1] <== birthMonth;
    credHasher.inputs[2] <== birthDay;
    credHasher.inputs[3] <== Huser;

    component sigVerifier = EdDSAPoseidonVerifier();
    sigVerifier.enabled <== 1;
    sigVerifier.Ax <== Ax;
    sigVerifier.Ay <== Ay;
    sigVerifier.R8x <== R8x;
    sigVerifier.R8y <== R8y;
    sigVerifier.S <== S;
    sigVerifier.M <== credHasher.out;

    // ── 3. Calendar & range validation ────────────────────────────────────
    component validBirth = ValidDate(1900, 2100);
    validBirth.year <== birthYear;
    validBirth.month <== birthMonth;
    validBirth.day <== birthDay;

    component validCurrent = ValidDate(2020, 2100);
    validCurrent.year <== currentYear;
    validCurrent.month <== currentMonth;
    validCurrent.day <== currentDay;

    // minAge in [1, 150]
    component minAgeBits = Num2Bits(8);
    minAgeBits.in <== minAge;
    component minAgeGe = GreaterEqThan(8);
    minAgeGe.in[0] <== minAge;
    minAgeGe.in[1] <== 1;
    minAgeGe.out === 1;
    component minAgeLe = LessEqThan(8);
    minAgeLe.in[0] <== minAge;
    minAgeLe.in[1] <== 150;
    minAgeLe.out === 1;

    // Ensure birthDate <= currentDate (no future DOB)
    signal birthPacked <== birthYear * 10000 + birthMonth * 100 + birthDay;
    signal currentPacked <== currentYear * 10000 + currentMonth * 100 + currentDay;
    component dobOrder = LessEqThan(26);
    dobOrder.in[0] <== birthPacked;
    dobOrder.in[1] <== currentPacked;
    dobOrder.out === 1;

    // ── 4. Birthday-aware age check ───────────────────────────────────────
    signal ageYears <== currentYear - birthYear;

    component yearGt = GreaterThan(12);
    yearGt.in[0] <== ageYears;
    yearGt.in[1] <== minAge;

    component yearEq = IsEqual();
    yearEq.in[0] <== ageYears;
    yearEq.in[1] <== minAge;

    component monthGt = GreaterThan(4);
    monthGt.in[0] <== currentMonth;
    monthGt.in[1] <== birthMonth;

    component monthEq = IsEqual();
    monthEq.in[0] <== currentMonth;
    monthEq.in[1] <== birthMonth;

    component dayGe = GreaterEqThan(5);
    dayGe.in[0] <== currentDay;
    dayGe.in[1] <== birthDay;

    signal monthDayOk <== monthGt.out + monthEq.out * dayGe.out;
    signal ageOk <== yearGt.out + yearEq.out * monthDayOk;

    ageOk === 1;
    verified <== ageOk;

    // ── 5. Domain-separated, nonce-bound nullifier ────────────────────────
    // DOMAIN_NULLIFIER = 1901 (distinct non-zero field domain tag)
    component nullifierHasher = Poseidon(4);
    nullifierHasher.inputs[0] <== 1901;
    nullifierHasher.inputs[1] <== sk;
    nullifierHasher.inputs[2] <== verifierId;
    nullifierHasher.inputs[3] <== nonce;
    nullifier <== nullifierHasher.out;
}

component main {public [verifierId, nonce, currentYear, currentMonth, currentDay, minAge, Ax, Ay]} = AgeVerify();
