/**
 * Generate the CooL conformance vectors — the shared source of truth consumed
 * by both code repos (N4, N5, R1). Deterministic: fixed seeds, salts, ids, and
 * timestamps mean re-running produces byte-identical output.
 *
 * Writes the same files to three locations so each repo's CI is self-contained:
 *   - cool-spec/examples            (authoritative, human-readable)
 *   - cool-sdk/test/vectors         (SDK CI)
 *   - cool-verifier/test/vectors    (verifier CI)
 *
 * Run with:  npm run vectors   (builds dist first, then runs this script)
 *
 * Every vector is verified against the SAME core the SDK/CLI use BEFORE being
 * written; if any vector does not match its declared expectation the script
 * throws and writes nothing.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Cool,
  generateKeypair,
  mergeDirectories,
  MemoryLog,
  recordLeafData,
  bindingHash,
  coreOf,
  verifyReceipt,
} from "../dist/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const sdkRoot = path.resolve(here, "..");
const workspaceRoot = path.resolve(sdkRoot, "..");

// Write to each repo that is present. The SDK's own copy is always written;
// the cool-spec and cool-verifier copies are written only when those sibling
// repos exist (so a standalone SDK checkout's CI still works).
const OUT_DIRS = [
  { dir: path.join(sdkRoot, "test", "vectors"), repo: sdkRoot },
  { dir: path.join(workspaceRoot, "cool-spec", "examples"), repo: path.join(workspaceRoot, "cool-spec") },
  { dir: path.join(workspaceRoot, "cool-verifier", "test", "vectors"), repo: path.join(workspaceRoot, "cool-verifier") },
].filter((o) => fs.existsSync(o.repo));

// ---------------------------------------------------------------------------
// Deterministic inputs (NOT secrets — throwaway demo material only).
// ---------------------------------------------------------------------------
const signing = generateKeypair("cool-sign-2026Q2-01", { seed: new Uint8Array(32).fill(7) });
const logKey = generateKeypair("cool-log-demo-01", { seed: new Uint8Array(32).fill(9) });

let saltCounter = 0;
const newSalt = () =>
  "hex:" + crypto.createHash("sha256").update(`cool-vector-salt:${saltCounter++}`).digest("hex").slice(0, 32);

const IDS = [
  "01J6XR7K8M2Q3N5P7R9TVWXYZ0",
  "01J6XR7K8M2Q3N5P7R9TVWXYZ1",
  "01J6XR7K8M2Q3N5P7R9TVWXYZ2",
  "01J6XR7K8M2Q3N5P7R9TVWXYZ3",
];
let idCounter = 0;
const newId = () => IDS[idCounter++];

let seqCounter = 1048576;
const seq = () => seqCounter++;

const ISSUED_AT = "2026-06-22T10:14:07.221Z";
const STH_TIME = "2026-06-22T10:14:07.300Z";
const clock = () => ISSUED_AT;

// ---------------------------------------------------------------------------
// Build the two valid receipts.
// ---------------------------------------------------------------------------
const PROMPT = "applicant_id=4471; income=52000; debts=18400; history_months=14";
const OUTPUT = "DECLINED: insufficient credit history (score 612)";

const coolNone = new Cool({
  signing,
  log: "none",
  provider: "mock-local",
  backend: async () => ({ output: OUTPUT }),
  newSalt,
  newId,
  seq,
  clock,
});
const valid = (await coolNone.complete({
  model: "acme/credit-scorer@2026.06.0",
  prompt: PROMPT,
  params: { temperature: 0, seed: 7 },
})).receipt;

// Inclusion vector: prove leaf 0 in a tree of size 3 (non-trivial audit path).
const targetReceipt = (await coolNone.complete({
  model: "acme/credit-scorer@2026.06.0",
  prompt: PROMPT,
  params: { temperature: 0, seed: 7 },
})).receipt;

const log = new MemoryLog("demo", logKey);
log.append(recordLeafData(targetReceipt.binding_hash)); // leaf 0 (our target)
log.append(crypto.createHash("sha256").update("cool-vector-other-leaf-1").digest()); // leaf 1
log.append(crypto.createHash("sha256").update("cool-vector-other-leaf-2").digest()); // leaf 2
const sth = log.buildSTH(STH_TIME);

const validInclusion = {
  schema: "cool.receipt.v1",
  record: targetReceipt.record,
  binding_hash: targetReceipt.binding_hash,
  inclusion: { leaf_index: 0, tree_size: 3, audit_path: log.inclusionAuditPath(0) },
  sth,
  attestation: { mode: "mock", note: "no hardware quote in v0" },
  anchor: null,
  key_directory: mergeDirectories(signing, logKey),
};

// ---------------------------------------------------------------------------
// Tamper helpers.
// ---------------------------------------------------------------------------
const clone = (r) => JSON.parse(JSON.stringify(r));

/** Replace the first payload char of a `prefix:...` value with a different valid char. */
function mutatePayload(field, alphabet) {
  const idx = field.lastIndexOf(":") + 1;
  const ch = field[idx];
  const repl = ch === alphabet[0] ? alphabet[1] : alphabet[0];
  return field.slice(0, idx) + repl + field.slice(idx + 1);
}

const HEX = "0123456789abcdef".split("");
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("");

// mutated-input — change input_hash, recompute binding so signature is the failure.
const mutatedInput = clone(valid);
mutatedInput.record.request.input_hash = mutatePayload(mutatedInput.record.request.input_hash, HEX);
mutatedInput.binding_hash = bindingHash(coreOf(mutatedInput.record));

// mutated-output — change output_hash, recompute binding (matches Appendix A).
const mutatedOutput = clone(valid);
mutatedOutput.record.response.output_hash = mutatePayload(mutatedOutput.record.response.output_hash, HEX);
mutatedOutput.binding_hash = bindingHash(coreOf(mutatedOutput.record));

// swapped-weights-hash — change weights_hash, recompute binding.
const swappedWeights = clone(valid);
swappedWeights.record.model.weights_hash = mutatePayload(swappedWeights.record.model.weights_hash, HEX);
swappedWeights.binding_hash = bindingHash(coreOf(swappedWeights.record));

// injected-field — add an unexpected field to the core; rejected by the schema
// and breaks the binding. Demonstrates that the canonical core is closed.
const injectedField = clone(valid);
injectedField.record.model.note = "operator-injected field";

// corrupt-ml-dsa — flip a byte of the ML-DSA signature.
const corruptMlDsa = clone(valid);
corruptMlDsa.record.signature.ml_dsa = mutatePayload(corruptMlDsa.record.signature.ml_dsa, B64);

// corrupt-ed25519 — flip a byte of the Ed25519 signature.
const corruptEd25519 = clone(valid);
corruptEd25519.record.signature.ed25519 = mutatePayload(corruptEd25519.record.signature.ed25519, B64);

// corrupt-audit-path — flip a hash in the audit path; root no longer reconstructs.
const corruptAuditPath = clone(validInclusion);
corruptAuditPath.inclusion.audit_path[0] = mutatePayload(corruptAuditPath.inclusion.audit_path[0], HEX);

// tampered-sth-root — change the STH root; audit path reconstructs a different root.
const tamperedSthRoot = clone(validInclusion);
tamperedSthRoot.sth.root_hash = mutatePayload(tamperedSthRoot.sth.root_hash, HEX);

// ---------------------------------------------------------------------------
// Assemble the manifest and self-verify every vector before writing.
// ---------------------------------------------------------------------------
// expect_schema_valid: whether the file conforms to receipt.schema.json. Every
// vector is schema-valid EXCEPT injected-field, which deliberately violates the
// schema's additionalProperties guard to demonstrate that structural defense.
const vectors = [
  { file: "valid-receipt.json", receipt: valid, kind: "valid", expect_ok: true, expect_inclusion: false, expect_schema_valid: true },
  { file: "valid-receipt-with-inclusion.json", receipt: validInclusion, kind: "valid", expect_ok: true, expect_inclusion: true, expect_schema_valid: true },
  { file: "tampered/mutated-input.json", receipt: mutatedInput, kind: "tampered", expect_ok: false, expect_fail_domain: "signature", expect_schema_valid: true },
  { file: "tampered/mutated-output.json", receipt: mutatedOutput, kind: "tampered", expect_ok: false, expect_fail_domain: "signature", expect_schema_valid: true },
  { file: "tampered/swapped-weights-hash.json", receipt: swappedWeights, kind: "tampered", expect_ok: false, expect_fail_domain: "signature", expect_schema_valid: true },
  { file: "tampered/injected-field.json", receipt: injectedField, kind: "tampered", expect_ok: false, expect_fail_domain: "binding", expect_schema_valid: false },
  { file: "tampered/corrupt-ml-dsa.json", receipt: corruptMlDsa, kind: "tampered", expect_ok: false, expect_fail_domain: "signature", expect_schema_valid: true },
  { file: "tampered/corrupt-ed25519.json", receipt: corruptEd25519, kind: "tampered", expect_ok: false, expect_fail_domain: "signature", expect_schema_valid: true },
  { file: "tampered/corrupt-audit-path.json", receipt: corruptAuditPath, kind: "tampered", expect_ok: false, expect_fail_domain: "inclusion", expect_schema_valid: true },
  { file: "tampered/tampered-sth-root.json", receipt: tamperedSthRoot, kind: "tampered", expect_ok: false, expect_fail_domain: "inclusion", expect_schema_valid: true },
];

const firstFailedDomain = (verdict) => {
  for (const [name, check] of Object.entries(verdict.checks)) {
    if (check.status === "fail") return name;
  }
  return null;
};

for (const v of vectors) {
  const verdict = await verifyReceipt(v.receipt);
  if (verdict.ok !== v.expect_ok) {
    throw new Error(`vector ${v.file}: expected ok=${v.expect_ok} got ok=${verdict.ok} (${verdict.reasons.join("; ")})`);
  }
  if (v.kind === "tampered") {
    const failed = firstFailedDomain(verdict);
    if (failed !== v.expect_fail_domain) {
      throw new Error(`vector ${v.file}: expected first failing domain '${v.expect_fail_domain}', got '${failed}'`);
    }
  }
}

// ---------------------------------------------------------------------------
// Write all files to every output location.
// ---------------------------------------------------------------------------
const manifest = {
  schema: "cool.vectors.v1",
  describes: "cool.receipt.v1",
  note: "Shared conformance vectors. Each tampered vector MUST fail verification with the named domain. Generated by cool-sdk/scripts/generate-vectors.mjs — do not edit by hand.",
  vectors: vectors.map(({ receipt, ...meta }) => meta),
};

function writeAll(relPath, content) {
  for (const { dir } of OUT_DIRS) {
    const full = path.join(dir, relPath);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
}

for (const v of vectors) {
  writeAll(v.file, JSON.stringify(v.receipt, null, 2) + "\n");
}
writeAll("index.json", JSON.stringify(manifest, null, 2) + "\n");

console.log(`Generated ${vectors.length} vectors + manifest to:`);
for (const { dir } of OUT_DIRS) console.log("  " + path.relative(workspaceRoot, dir));
console.log("All vectors self-verified against the shared core.");
