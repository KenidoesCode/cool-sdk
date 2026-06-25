// Known-Answer Tests against OFFICIAL external vectors (not our own outputs):
//   SHA-256   — FIPS 180 / NIST published digests
//   Ed25519   — Google/C2SP Wycheproof ed25519_test.json
//   ML-DSA-65 — NIST ACVP FIPS-204 keyGen + sigVer internalProjection vectors
//
// The vector files are NOT committed (they are large official fixtures).
// Fetch them once into scripts/kat-vectors/ (or set COOL_KAT_VECTORS):
//   B=https://raw.githubusercontent.com
//   curl -L "$B/C2SP/wycheproof/master/testvectors_v1/ed25519_test.json" -o scripts/kat-vectors/ed25519_test.json
//   curl -L "$B/usnistgov/ACVP-Server/master/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json" -o scripts/kat-vectors/ML-DSA-keyGen-FIPS204_internalProjection.json
//   curl -L "$B/usnistgov/ACVP-Server/master/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json" -o scripts/kat-vectors/ML-DSA-sigVer-FIPS204_internalProjection.json
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2";
import { ed25519 } from "@noble/curves/ed25519";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";

const SP = process.env.COOL_KAT_VECTORS || fileURLToPath(new URL("./kat-vectors", import.meta.url));
const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const toHex = (b) => Buffer.from(b).toString("hex");
const utf8 = (s) => new TextEncoder().encode(s);

let exitBad = 0;

// ---------------- SHA-256 (FIPS 180-2 Appendix B) ----------------
console.log("=== SHA-256 KAT (FIPS 180 published digests) ===");
const sha256kats = [
  ["", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
  ["abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"],
];
let shaPass = 0;
for (const [msg, want] of sha256kats) {
  const got = toHex(sha256(utf8(msg)));
  const ok = got === want;
  if (!ok) exitBad = 1;
  shaPass += ok ? 1 : 0;
  console.log(`  SHA256(${JSON.stringify(msg).slice(0, 20)}) ${ok ? "MATCH" : "MISMATCH got=" + got}`);
}
console.log(`  SHA-256: ${shaPass}/${sha256kats.length} match\n`);

// ---------------- Ed25519 (Wycheproof) ----------------
console.log("=== Ed25519 KAT (Wycheproof ed25519_test.json) ===");
const wp = JSON.parse(readFileSync(`${SP}/ed25519_test.json`, "utf8"));
let edTested = 0, edMatch = 0;
const edMismatches = [];
for (const g of wp.testGroups) {
  const pk = hex(g.publicKey.pk);
  for (const t of g.tests) {
    let verified = false;
    try {
      verified = ed25519.verify(hex(t.sig), hex(t.msg), pk);
    } catch {
      verified = false; // malformed signature → reject
    }
    const expected = t.result === "valid"; // wycheproof ed25519 uses valid/invalid
    edTested++;
    if (verified === expected) edMatch++;
    else edMismatches.push({ tcId: t.tcId, comment: t.comment, expected: t.result, got: verified });
  }
}
console.log(`  source: ${wp.algorithm} | ${wp.testGroups.length} groups`);
console.log(`  Ed25519: ${edMatch}/${edTested} match`);
if (edMismatches.length) {
  exitBad = 1;
  console.log("  MISMATCHES:");
  for (const m of edMismatches.slice(0, 20)) console.log("   ", JSON.stringify(m));
}
console.log();

// ---------------- ML-DSA-65 keyGen (NIST ACVP) ----------------
console.log("=== ML-DSA-65 keyGen KAT (NIST ACVP FIPS-204) ===");
const kg = JSON.parse(readFileSync(`${SP}/ML-DSA-keyGen-FIPS204_internalProjection.json`, "utf8"));
let kgTested = 0, kgMatch = 0;
const kgFails = [];
for (const g of kg.testGroups) {
  if (g.parameterSet !== "ML-DSA-65") continue;
  for (const t of g.tests) {
    const out = ml_dsa65.keygen(hex(t.seed));
    const pkOk = toHex(out.publicKey) === t.pk.toLowerCase();
    const skOk = toHex(out.secretKey) === t.sk.toLowerCase();
    kgTested++;
    if (pkOk && skOk) kgMatch++;
    else kgFails.push({ tcId: t.tcId, pkOk, skOk });
  }
}
console.log(`  ML-DSA-65 keyGen: ${kgMatch}/${kgTested} match (seed → pk,sk byte-exact)`);
if (kgFails.length) { exitBad = 1; console.log("  FAILS:", JSON.stringify(kgFails.slice(0, 20))); }
console.log();

// ---------------- ML-DSA-65 sigVer (NIST ACVP) ----------------
console.log("=== ML-DSA-65 sigVer KAT (NIST ACVP FIPS-204) ===");
const sv = JSON.parse(readFileSync(`${SP}/ML-DSA-sigVer-FIPS204_internalProjection.json`, "utf8"));
let svTested = 0, svMatch = 0, svSkipped = 0;
const svMismatch = [];
for (const g of sv.testGroups) {
  if (g.parameterSet !== "ML-DSA-65") continue;
  const iface = g.signatureInterface;
  const pure = !g.preHash || g.preHash === "pure" || g.preHash === "none";
  for (const t of g.tests) {
    // Test only pure ML-DSA, non-externalMu cases mappable to noble's API.
    if (!pure || g.externalMu) { svSkipped++; continue; }
    const pk = hex(t.pk);
    const msg = hex(t.message);
    const sig = hex(t.signature);
    const ctx = t.context ? hex(t.context) : new Uint8Array(0);
    let verified;
    try {
      verified = iface === "internal"
        ? ml_dsa65.internal.verify(pk, msg, sig)
        : ml_dsa65.verify(pk, msg, sig, ctx);
    } catch {
      verified = false;
    }
    svTested++;
    if (verified === t.testPassed) svMatch++;
    else svMismatch.push({ tcId: t.tcId, iface, expected: t.testPassed, got: verified, reason: t.reason });
  }
}
console.log(`  ML-DSA-65 sigVer: ${svMatch}/${svTested} match (skipped ${svSkipped} preHash/externalMu cases)`);
if (svMismatch.length) { exitBad = 1; console.log("  MISMATCHES:"); for (const m of svMismatch.slice(0, 20)) console.log("   ", JSON.stringify(m)); }
console.log();

console.log(exitBad ? "*** KAT FAILURES PRESENT ***" : "ALL KATs MATCHED OFFICIAL VECTORS");
process.exit(exitBad);
