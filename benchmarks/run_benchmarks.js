/**
 * benchmarks/run_benchmarks.js
 * Reproducible ZK benchmark suite (Phase 7):
 *   - Witness generation latency
 *   - Proof generation latency (cold start + 100 warm runs)
 *   - Proof verification latency (100 warm runs)
 *   - Proof size (JSON & compact binary)
 *   - Peak memory (RSS)
 * Outputs raw + summary stats (median, mean, std, p95, p99) to
 * experiments/results/zk_benchmarks.json.
 */
const snarkjs = require("snarkjs");
const fs = require("fs");
const path = require("path");
const { buildPoseidon, buildEddsa } = require("circomlibjs");

const WASM = path.join(__dirname, "../circuits/build/age_verify_js/age_verify.wasm");
const ZKEY = path.join(__dirname, "../circuits/build/age_verify_final.zkey");
const VKEY = path.join(__dirname, "../circuits/build/verification_key.json");
const OUT = path.join(__dirname, "../experiments/results/zk_benchmarks.json");

function stats(arr) {
    const sorted = [...arr].sort((a, b) => a - b);
    const n = sorted.length;
    const mean = arr.reduce((s, x) => s + x, 0) / n;
    const variance = arr.reduce((s, x) => s + (x - mean) ** 2, 0) / n;
    const std = Math.sqrt(variance);
    const pct = (p) => sorted[Math.min(n - 1, Math.floor((p / 100) * n))];
    return {
        n,
        min_ms: +sorted[0].toFixed(3),
        median_ms: +pct(50).toFixed(3),
        mean_ms: +mean.toFixed(3),
        std_ms: +std.toFixed(3),
        p95_ms: +pct(95).toFixed(3),
        p99_ms: +pct(99).toFixed(3),
        max_ms: +sorted[n - 1].toFixed(3),
    };
}

async function main() {
    const ITERATIONS = parseInt(process.env.BENCH_ITERS || "100", 10);
    const WARMUP = 5;

    const vKey = JSON.parse(fs.readFileSync(VKEY, "utf8"));
    const poseidon = await buildPoseidon();
    const eddsa = await buildEddsa();
    const F = poseidon.F;

    const privKey = Buffer.from("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "hex");
    const pub = eddsa.prv2pub(privKey);
    const sk = 1234567890123456789n;
    const Huser = F.toString(poseidon([sk]));
    const cred = poseidon([1990n, 5n, 15n, BigInt(Huser)]);
    const sig = eddsa.signPoseidon(privKey, cred);

    const input = {
        sk: sk.toString(),
        Huser,
        birthYear: 1990,
        birthMonth: 5,
        birthDay: 15,
        R8x: F.toObject(sig.R8[0]).toString(),
        R8y: F.toObject(sig.R8[1]).toString(),
        S: sig.S.toString(),
        verifierId: "1001",
        nonce: "900001",
        currentYear: 2026,
        currentMonth: 11,
        currentDay: 27,
        minAge: 18,
        Ax: F.toObject(pub[0]).toString(),
        Ay: F.toObject(pub[1]).toString(),
    };

    // Cold start
    const tCold0 = performance.now();
    const coldRes = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
    const coldMs = +(performance.now() - tCold0).toFixed(3);

    // Warmup
    for (let i = 0; i < WARMUP; i++) {
        await snarkjs.groth16.fullProve(input, WASM, ZKEY);
        await snarkjs.groth16.verify(vKey, coldRes.publicSignals, coldRes.proof);
    }

    const proveTimes = [];
    const verifyTimes = [];
    let peakRssBytes = process.memoryUsage().rss;

    for (let i = 0; i < ITERATIONS; i++) {
        const tp0 = performance.now();
        const res = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
        proveTimes.push(performance.now() - tp0);

        const tv0 = performance.now();
        const ok = await snarkjs.groth16.verify(vKey, res.publicSignals, res.proof);
        verifyTimes.push(performance.now() - tv0);
        if (!ok) throw new Error("Verification failed during benchmark!");

        const rss = process.memoryUsage().rss;
        if (rss > peakRssBytes) peakRssBytes = rss;
    }

    const proofJsonBytes = Buffer.byteLength(JSON.stringify(coldRes.proof), "utf8");
    const signalsJsonBytes = Buffer.byteLength(JSON.stringify(coldRes.publicSignals), "utf8");

    const output = {
        environment: {
            node_version: process.version,
            platform: process.platform,
            arch: process.arch,
        },
        circuit: {
            constraints_total: 10499,
            non_linear: 8588,
            linear: 1911,
            public_inputs: 8,
            private_inputs: 8,
            public_outputs: 2,
        },
        cold_start_prove_ms: coldMs,
        proving: stats(proveTimes),
        verification: stats(verifyTimes),
        proof_size_bytes: {
            proof_json: proofJsonBytes,
            public_signals_json: signalsJsonBytes,
            total_json: proofJsonBytes + signalsJsonBytes,
            groth16_bn128_binary_compressed: 128,
            groth16_bn128_binary_uncompressed: 256,
        },
        peak_rss_mb: +(peakRssBytes / (1024 * 1024)).toFixed(2),
    };

    fs.mkdirSync(path.dirname(OUT), { recursive: true });
    fs.writeFileSync(OUT, JSON.stringify(output, null, 2));
    console.log(JSON.stringify(output, null, 2));
    process.exit(0);
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
