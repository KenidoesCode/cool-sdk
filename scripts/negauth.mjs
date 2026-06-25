// Negative authentication tests: a receipt must only verify under the key
// material that actually signed it. An attacker must not be able to make a
// record verify as signed by someone else's key.
import { Cool, generateKeypair, verifyReceipt, coreOf, recordSigningMessage, hybridSign } from "../dist/index.js";

const A = generateKeypair("cool-sign-2026Q2-01", { seed: new Uint8Array(32).fill(7) });
const B = generateKeypair("cool-sign-2026Q2-01", { seed: new Uint8Array(32).fill(99) }); // unrelated, same key_id label
const logK = generateKeypair("cool-log-demo-01", { seed: new Uint8Array(32).fill(9) });
const clone = (r) => JSON.parse(JSON.stringify(r));
const mkCool = (signing) => new Cool({ signing, logKey: logK, log: "memory", backend: async () => ({ output: "DECLINED" }),
  newSalt: () => "hex:" + "ab".repeat(16), newId: () => "01J6XR7K8M2Q3N5P7R9TVWXYZ0", seq: () => 1, clock: () => "2026-06-22T10:14:07.221Z" });

const ok = async (r) => (await verifyReceipt(r)).ok;
let fail = 0;
const line = (label, pass, extra = "") => { console.log(`  ${pass ? "PASS" : "FAIL"}  ${label}${extra ? "  — " + extra : ""}`); if (!pass) fail = 1; };

const base = (await mkCool(A).complete({ model: "acme/credit-scorer@2026.06.0", prompt: "applicant #4471", params: {} })).receipt;
console.log("baseline receipt (signed by key A) verifies:", await ok(base));

// Test 1 — sign the SAME record with an unrelated key B, but keep A's public key in the directory.
{
  const r = clone(base);
  const msg = recordSigningMessage(coreOf(r.record), r.binding_hash);
  r.record.signature = hybridSign(msg, B); // B signs A's exact core‖binding
  // key_directory still advertises A's public key for this key_id
  const v = await verifyReceipt(r);
  line("record signed by unrelated key B, directory states A's key → REJECTED", v.ok === false && v.checks.signature.status === "fail", v.checks.signature.detail);
}

// Test 2 — keep A's real signature, but swap A's public key for the attacker's (B's) in the directory.
{
  const r = clone(base);
  r.key_directory["cool-sign-2026Q2-01"] = B.directoryEntry; // attacker-supplied public keys
  const v = await verifyReceipt(r);
  line("attacker swaps in B's public keys, keeps A's signature → REJECTED", v.ok === false && v.checks.signature.status === "fail");
}

// Test 3 — signature transplant: a valid signature from a DIFFERENT record.
{
  const other = (await mkCool(A).complete({ model: "acme/credit-scorer@2026.06.0", prompt: "DIFFERENT applicant", params: {} })).receipt;
  const r = clone(base);
  r.record.signature = clone(other.record.signature); // A's signature, but over a different message
  const v = await verifyReceipt(r);
  line("transplanting A's signature from another record → REJECTED", v.ok === false && v.checks.signature.status === "fail");
}

// Test 4 — the HONEST limitation: a full re-sign with attacker keys under the same key_id label
// produces a self-consistent receipt. It verifies — but as a DIFFERENT signer. CooL proves
// "the holder of the key material in key_directory[key_id] signed this", NOT a real-world identity.
{
  const r = clone(base);
  const msg = recordSigningMessage(coreOf(r.record), r.binding_hash);
  r.record.signature = hybridSign(msg, B);
  r.key_directory["cool-sign-2026Q2-01"] = B.directoryEntry; // attacker controls both halves
  const v = await verifyReceipt(r);
  const keyChanged = base.key_directory["cool-sign-2026Q2-01"].ed25519_pub !== r.key_directory["cool-sign-2026Q2-01"].ed25519_pub;
  line("full re-sign with B + B's directory entry verifies (EXPECTED) — but the key material differs",
    v.ok === true && keyChanged, "this is why key_id→identity binding is out of scope (spec §02)");
  console.log("    base key_id A ed25519_pub :", base.key_directory["cool-sign-2026Q2-01"].ed25519_pub.slice(0, 40), "...");
  console.log("    re-signed   B ed25519_pub :", r.key_directory["cool-sign-2026Q2-01"].ed25519_pub.slice(0, 40), "...");
}

console.log("\n" + (fail ? "*** NEGATIVE-AUTH FAILURE ***" : "NEGATIVE AUTH: a record verifies ONLY under the key material that signed it"));
process.exit(fail);
