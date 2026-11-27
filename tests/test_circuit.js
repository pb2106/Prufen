/**
 * tests/test_circuit.js
 * Suite A — Comprehensive ZK Circuit Correctness, Privacy, Nullifier & Date Boundary Tests
 * Run from Prufen root: node tests/test_circuit.js
 */
const snarkjs = require("snarkjs");
const fs = require("fs");
const path = require("path");
const { buildPoseidon, buildEddsa, buildBabyjub } = require("circomlibjs");

const WASM = path.join(__dirname, "../circuits/build/age_verify_js/age_verify.wasm");
const ZKEY = path.join(__dirname, "../circuits/build/age_verify_final.zkey");
const VKEY = path.join(__dirname, "../circuits/build/verification_key.json");

let poseidon, eddsa, babyJub, F, vKey;
let issuerPrivKey, issuerPub;
let passed = 0, failed = 0;

function ok(label, cond) {
    if (cond) {
        console.log(`  ✅ PASS: ${label}`);
        passed++;
    } else {
        console.error(`  ❌ FAIL: ${label}`);
        failed++;
    }
}

async function makeCredential(sk, birthYear, birthMonth, birthDay) {
    const hUserObj = poseidon([BigInt(sk)]);
    const Huser = F.toString(hUserObj);
    const credObj = poseidon([BigInt(birthYear), BigInt(birthMonth), BigInt(birthDay), BigInt(Huser)]);
    const sig = eddsa.signPoseidon(issuerPrivKey, credObj);
    return {
        sk: sk.toString(),
        Huser,
        birthYear,
        birthMonth,
        birthDay,
        R8x: F.toObject(sig.R8[0]).toString(),
        R8y: F.toObject(sig.R8[1]).toString(),
        S: sig.S.toString(),
        Ax: F.toObject(issuerPub[0]).toString(),
        Ay: F.toObject(issuerPub[1]).toString(),
    };
}

function buildInput(cred, { verifierId = "1001", nonce = "90001", currentYear = 2024, currentMonth = 6, currentDay = 15, minAge = 18 } = {}) {
    return {
        ...cred,
        verifierId: verifierId.toString(),
        nonce: nonce.toString(),
        currentYear,
        currentMonth,
        currentDay,
        minAge,
    };
}

async function expectProveFails(label, input) {
    try {
        await snarkjs.groth16.fullProve(input, WASM, ZKEY);
        ok(`${label} (should have failed)`, false);
    } catch (_) {
        ok(label, true);
    }
}

async function expectProveSucceeds(label, input) {
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
    const valid = await snarkjs.groth16.verify(vKey, publicSignals, proof);
    ok(label, valid === true && publicSignals[0] === "1");
    return { proof, publicSignals };
}

// ── 1. Private Huser & Holder Binding Tests ──────────────────────────────────
async function test_private_huser_and_binding() {
    console.log("\n[1] Private Huser & Holder Binding");
    const sk1 = 1234567890123456789n;
    const sk2 = 9876543210987654321n;
    const cred1 = await makeCredential(sk1, 1990, 5, 10);
    const cred2 = await makeCredential(sk2, 1990, 5, 10);

    // Same user, different verifiers -> no common holder-specific public signal
    const p1 = await expectProveSucceeds("User 1 -> Verifier A", buildInput(cred1, { verifierId: "111", nonce: "1001" }));
    const p2 = await expectProveSucceeds("User 1 -> Verifier B", buildInput(cred1, { verifierId: "222", nonce: "1002" }));

    ok("publicSignals length is 10 (no Huser)", p1.publicSignals.length === 10);
    ok("Huser not present in publicSignals", !p1.publicSignals.includes(cred1.Huser));
    ok("Different verifiers yield different nullifiers", p1.publicSignals[1] !== p2.publicSignals[1]);

    // Same user, same verifier, different nonces -> no stable holder-specific public field
    const p3 = await expectProveSucceeds("User 1 -> Verifier A (new nonce)", buildInput(cred1, { verifierId: "111", nonce: "1003" }));
    ok("New nonce yields independent nullifier", p1.publicSignals[1] !== p3.publicSignals[1]);

    // Different users -> valid proofs, distinct nullifiers
    const pUser2 = await expectProveSucceeds("User 2 -> Verifier A", buildInput(cred2, { verifierId: "111", nonce: "1001" }));
    ok("Different users produce distinct nullifiers", p1.publicSignals[1] !== pUser2.publicSignals[1]);

    // Altered Huser -> fails
    await expectProveFails("Altered Huser rejected", buildInput({ ...cred1, Huser: "12345" }));

    // Wrong holder secret sk -> fails
    await expectProveFails("Wrong sk rejected", buildInput({ ...cred1, sk: sk2.toString() }));

    // Wrong issuer key -> fails
    await expectProveFails("Wrong issuer Ax rejected", buildInput({ ...cred1, Ax: "12345" }));

    // Old-circuit publicSignals (e.g. 6 elements) -> rejected by new verifier
    const oldFormatVerify = await snarkjs.groth16.verify(vKey, p1.publicSignals.slice(0, 6), p1.proof);
    ok("Old-circuit public signal count rejected by new verifier", oldFormatVerify === false);
}

// ── 2. Nullifier & Request Binding Tests ─────────────────────────────────────
async function test_nullifier_and_request_binding() {
    console.log("\n[2] Nullifier & Request Binding");
    const cred = await makeCredential(42424242n, 1995, 3, 20);
    const r1 = await expectProveSucceeds("Nullifier baseline", buildInput(cred, { verifierId: "500", nonce: "777" }));
    const r2 = await expectProveSucceeds("Nullifier deterministic for same (sk, vid, nonce)", buildInput(cred, { verifierId: "500", nonce: "777" }));
    ok("Same (sk, vid, nonce) yields identical nullifier", r1.publicSignals[1] === r2.publicSignals[1]);

    // Altered nonce in public signals -> proof invalid
    const tamperedSignals = [...r1.publicSignals];
    tamperedSignals[3] = "778";
    const validTamperedNonce = await snarkjs.groth16.verify(vKey, tamperedSignals, r1.proof);
    ok("Altered nonce in publicSignals rejected", validTamperedNonce === false);

    // Altered verifierId in public signals -> proof invalid
    const tamperedVid = [...r1.publicSignals];
    tamperedVid[2] = "501";
    const validTamperedVid = await snarkjs.groth16.verify(vKey, tamperedVid, r1.proof);
    ok("Altered verifierId in publicSignals rejected", validTamperedVid === false);

    // Tampered proof pi_a -> rejected
    const tamperedProof = JSON.parse(JSON.stringify(r1.proof));
    tamperedProof.pi_a[0] = "1";
    const validTamperedProof = await snarkjs.groth16.verify(vKey, r1.publicSignals, tamperedProof);
    ok("Tampered Groth16 proof rejected", validTamperedProof === false);
}

// ── 3. Birthday & Calendar Boundary Tests ────────────────────────────────────
async function test_date_and_age_boundaries() {
    console.log("\n[3] Birthday, Leap-Year & Calendar Boundary Tests");
    const sk = 77777777n;

    // Birthday today: born 2006-06-15, current 2024-06-15, minAge=18 -> Accept
    await expectProveSucceeds("Birthday today (2006-06-15 on 2024-06-15) accepted",
        buildInput(await makeCredential(sk, 2006, 6, 15), { currentYear: 2024, currentMonth: 6, currentDay: 15, minAge: 18 }));

    // One day before birthday: born 2006-06-16, current 2024-06-15 -> Reject
    await expectProveFails("One day before birthday (2006-06-16 on 2024-06-15) rejected",
        buildInput(await makeCredential(sk, 2006, 6, 16), { currentYear: 2024, currentMonth: 6, currentDay: 15, minAge: 18 }));

    // One day after birthday: born 2006-06-14, current 2024-06-15 -> Accept
    await expectProveSucceeds("One day after birthday (2006-06-14 on 2024-06-15) accepted",
        buildInput(await makeCredential(sk, 2006, 6, 14), { currentYear: 2024, currentMonth: 6, currentDay: 15, minAge: 18 }));

    // Feb 29 leap year: born 2004-02-29, current 2024-02-29, minAge=20 -> Accept
    await expectProveSucceeds("Feb 29 on leap year (2004-02-29 on 2024-02-29, minAge=20) accepted",
        buildInput(await makeCredential(sk, 2004, 2, 29), { currentYear: 2024, currentMonth: 2, currentDay: 29, minAge: 20 }));

    // Feb 29 non-leap year policy: born 2004-02-29, current 2023-02-28 (minAge=19) -> Reject; 2023-03-01 -> Accept
    await expectProveFails("Feb 29 on non-leap Feb 28 (2004-02-29 on 2023-02-28, minAge=19) rejected",
        buildInput(await makeCredential(sk, 2004, 2, 29), { currentYear: 2023, currentMonth: 2, currentDay: 28, minAge: 19 }));
    await expectProveSucceeds("Feb 29 on non-leap Mar 1 (2004-02-29 on 2023-03-01, minAge=19) accepted",
        buildInput(await makeCredential(sk, 2004, 2, 29), { currentYear: 2023, currentMonth: 3, currentDay: 1, minAge: 19 }));

    // Century leap-year rules: 2000-02-29 valid, 1900-02-29 invalid, 2003-02-29 invalid
    await expectProveSucceeds("Feb 29, 2000 (divisible by 400) accepted",
        buildInput(await makeCredential(sk, 2000, 2, 29), { currentYear: 2024, currentMonth: 6, currentDay: 15, minAge: 18 }));
    await expectProveFails("Feb 29, 1900 (not leap year) rejected",
        buildInput(await makeCredential(sk, 1900, 2, 29), { currentYear: 2024, currentMonth: 6, currentDay: 15, minAge: 18 }));
    await expectProveFails("Feb 29, 2003 (not leap year) rejected",
        buildInput(await makeCredential(sk, 2003, 2, 29), { currentYear: 2024, currentMonth: 6, currentDay: 15, minAge: 18 }));

    // Invalid calendar dates
    await expectProveFails("Month = 0 rejected",
        buildInput(await makeCredential(sk, 1990, 0, 10)));
    await expectProveFails("Month = 13 rejected",
        buildInput(await makeCredential(sk, 1990, 13, 10)));
    await expectProveFails("Day = 0 rejected",
        buildInput(await makeCredential(sk, 1990, 5, 0)));
    await expectProveFails("April 31 rejected",
        buildInput(await makeCredential(sk, 1990, 4, 31)));

    // Invalid minAge & field overflow
    await expectProveFails("minAge = 0 rejected",
        buildInput(await makeCredential(sk, 1990, 5, 10), { minAge: 0 }));
    await expectProveFails("minAge = 151 rejected",
        buildInput(await makeCredential(sk, 1990, 5, 10), { minAge: 151 }));
    await expectProveFails("Field overflow birthYear rejected",
        buildInput(await makeCredential(sk, "21888242871839275222246405745257275088548364400416034343698204186575808495616", 5, 10)));
}

async function main() {
    vKey = JSON.parse(fs.readFileSync(VKEY, "utf8"));
    poseidon = await buildPoseidon();
    eddsa = await buildEddsa();
    babyJub = await buildBabyjub();
    F = poseidon.F;

    issuerPrivKey = Buffer.from("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "hex");
    issuerPub = eddsa.prv2pub(issuerPrivKey);

    console.log("=== Suite A: tests/test_circuit.js ===");
    await test_private_huser_and_binding();
    await test_nullifier_and_request_binding();
    await test_date_and_age_boundaries();

    console.log(`\n=== Circuit Tests: ${passed + failed} total | ${passed} passed | ${failed} failed ===`);
    process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
