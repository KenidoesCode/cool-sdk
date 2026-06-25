// Adversarial canonicalization tests. The threat: if two DIFFERENT logical
// records can produce the SAME canonical bytes, or one record can encode two
// ways, then a signature/binding over one could cover another. We attack:
//   1. map-ordering        — must normalize (reorder → identical bytes)
//   2. injectivity         — distinct logical values → distinct bytes
//   3. non-canonical CBOR  — decoding non-minimal ints / dup keys / indefinite
//                            length under deterministic decode must be rejected
//   4. float/number edges  — NaN, ±0, Infinity, int-vs-float, JSON precision
//   5. end-to-end          — reordered / duplicate-key / whitespaced receipts
//                            parse to the SAME core (same binding); a changed
//                            value changes the binding.
import { encode, decode, cdeEncodeOptions, dcborDecodeOptions } from "cbor2";
import { canonicalCbor, bindingHash } from "../dist/index.js";

const toHex = (b) => Buffer.from(b).toString("hex");
const eq = (a, b) => toHex(canonicalCbor(a)) === toHex(canonicalCbor(b));
let findings = [];
let fail = 0;

function expect(cond, label) {
  console.log(`  ${cond ? "PASS" : "FAIL"}  ${label}`);
  if (!cond) fail = 1;
}

console.log("=== 1. Map-ordering is normalized (reorder → identical bytes) ===");
const xs = (() => { let s = 99 >>> 0; return () => { s ^= s << 13; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; }; })();
let orderOk = 0;
for (let t = 0; t < 2000; t++) {
  const keys = ["m", "a", "z", "b", "q", "c"].slice(0, 2 + Math.floor(xs() * 4));
  const obj1 = {}, obj2 = {};
  for (const k of keys) obj1[k] = Math.floor(xs() * 100);
  for (const k of [...keys].reverse()) obj2[k] = obj1[k];
  if (eq(obj1, obj2)) orderOk++;
}
expect(orderOk === 2000, `2000/2000 reordered objects → identical canonical bytes (got ${orderOk})`);

console.log("\n=== 2. Injectivity: distinct logical values → distinct bytes ===");
const distinctPairs = [
  [1, 2, "1 vs 2"],
  [1, "1", "number 1 vs string \"1\""],
  [1, true, "1 vs true"],
  [0, false, "0 vs false"],
  [null, 0, "null vs 0"],
  [[1, 2], [2, 1], "[1,2] vs [2,1]"],
  [{ a: 1 }, { a: 1, b: null }, "{a:1} vs {a:1,b:null}"],
  ["a", "b", "\"a\" vs \"b\""],
  [10, 256, "10 vs 256 (int width)"],
  [256, 65536, "256 vs 65536"],
  [65536, 2 ** 32, "65536 vs 2^32"],
  [{ a: { b: 1 } }, { a: { b: 2 } }, "nested {a:{b:1}} vs {a:{b:2}}"],
  ["", " ", "\"\" vs \" \""],
];
let distinctOk = 0;
for (const [x, y, label] of distinctPairs) {
  const differ = !eq(x, y);
  if (differ) distinctOk++; else console.log(`    COLLISION: ${label}`);
}
expect(distinctOk === distinctPairs.length, `${distinctOk}/${distinctPairs.length} distinct-value pairs encode to distinct bytes`);

console.log("\n=== 3. Non-canonical CBOR is rejected by deterministic decode ===");
// 3a. Non-minimal integer: 1 encoded as uint8 (0x18 0x01) instead of 0x01.
try {
  decode(Uint8Array.from([0x18, 0x01]), dcborDecodeOptions);
  expect(false, "non-minimal int (0x1801) should be rejected");
} catch (e) {
  expect(true, `non-minimal int (0x1801) rejected: ${e.message.split("\n")[0]}`);
}
// 3b. Duplicate map keys: {1:1, 1:2} → a2 01 01 01 02
try {
  decode(Uint8Array.from([0xa2, 0x01, 0x01, 0x01, 0x02]), dcborDecodeOptions);
  expect(false, "duplicate map keys should be rejected");
} catch (e) {
  expect(true, `duplicate map keys rejected: ${e.message.split("\n")[0]}`);
}
// 3c. Indefinite-length array: 0x9f 01 02 0xff
try {
  decode(Uint8Array.from([0x9f, 0x01, 0x02, 0xff]), dcborDecodeOptions);
  expect(false, "indefinite-length array should be rejected");
} catch (e) {
  expect(true, `indefinite-length array rejected: ${e.message.split("\n")[0]}`);
}
// 3d. Sanity: our own canonical output round-trips under strict decode.
try {
  const bytes = canonicalCbor({ b: 2, a: 1, c: [3, 2, 1] });
  decode(bytes, dcborDecodeOptions);
  expect(true, "our canonical output is accepted by strict (dcbor) decode");
} catch (e) {
  expect(false, `our canonical output rejected by strict decode: ${e.message}`);
}

console.log("\n=== 4. Float / number edge cases (reported honestly) ===");
const report = (label, val) => {
  let info;
  try { info = toHex(canonicalCbor(val)); } catch (e) { info = "THROWS: " + e.message.split("\n")[0]; }
  console.log(`    ${label} -> ${info}`);
  return info;
};
const intOne = report("int 1", 1);
const floatOne = report("float 1.0 (=== 1 in JS)", 1.0);
findings.push(`int 1 and 1.0 are the same JS Number; encode identically (${intOne === floatOne}).`);
const zero = report("0", 0);
const negZero = report("-0", -0);
if (zero !== negZero) findings.push("-0 encodes DIFFERENTLY from 0 (negative zero distinguished).");
else findings.push("-0 and 0 encode identically.");
report("NaN", NaN);
report("Infinity", Infinity);
report("0.1", 0.1);
findings.push("NaN/Infinity cannot appear in a receipt: JSON has no such literals, so JSON.parse never yields them.");
// JSON numeric precision boundary
const j1 = JSON.parse('{"seq":9007199254740993}');
const j2 = JSON.parse('{"seq":9007199254740992}');
const samePrecision = eq(j1, j2);
console.log(`    JSON 9007199254740993 vs ...992 parse-collide: ${samePrecision}`);
findings.push(`Two distinct JSON integer texts above 2^53 parse to the same JS Number (collide=${samePrecision}); this is a JSON/JS limitation, not a CBOR one, and does not let an attacker change a record's meaning.`);

console.log("\n=== 5. End-to-end: receipt re-serialization cannot change the core's binding ===");
const core = {
  schema: "cool.inference.v1", record_id: "01J6XR7K8M2Q3N5P7R9TVWXYZ0",
  time: { issued_at: "2026-06-22T10:14:07.221Z", seq: 1048576 },
  model: { id: "acme/m", version: "1", weights_hash: "mh:sha256:" + "0".repeat(64), provider: "p" },
  request: { input_hash: "mh:sha256:" + "1".repeat(64), input_salt: "hex:" + "2".repeat(32), params_hash: "mh:sha256:" + "3".repeat(64) },
  response: { output_hash: "mh:sha256:" + "4".repeat(64), output_salt: "hex:" + "5".repeat(32) },
  runtime: { tee_vendor: "none", mode: "mock", enclave_measurement: null, tee_quote: null },
};
const b0 = bindingHash(core);
// reordered JSON keys
const reordered = JSON.parse(JSON.stringify(core, ["runtime","response","request","model","time","record_id","schema","issued_at","seq","id","version","weights_hash","provider","input_hash","input_salt","params_hash","output_hash","output_salt","tee_vendor","mode","enclave_measurement","tee_quote"].length ? undefined : undefined));
const reorderedManual = { runtime: core.runtime, response: core.response, request: core.request, model: core.model, time: core.time, record_id: core.record_id, schema: core.schema };
expect(bindingHash(reorderedManual) === b0, "reordered core keys → identical binding_hash");
// duplicate-key JSON text (last value wins) that matches the core
const dupText = '{"schema":"x","schema":"cool.inference.v1","record_id":"01J6XR7K8M2Q3N5P7R9TVWXYZ0","time":{"issued_at":"2026-06-22T10:14:07.221Z","seq":1048576},"model":{"id":"acme/m","version":"1","weights_hash":"mh:sha256:' + "0".repeat(64) + '","provider":"p"},"request":{"input_hash":"mh:sha256:' + "1".repeat(64) + '","input_salt":"hex:' + "2".repeat(32) + '","params_hash":"mh:sha256:' + "3".repeat(64) + '"},"response":{"output_hash":"mh:sha256:' + "4".repeat(64) + '","output_salt":"hex:' + "5".repeat(32) + '"},"runtime":{"tee_vendor":"none","mode":"mock","enclave_measurement":null,"tee_quote":null}}';
expect(bindingHash(JSON.parse(dupText)) === b0, "duplicate-key JSON (last wins) → identical binding_hash (no second meaning sneaks in)");
// any value change → different binding
const changed = JSON.parse(JSON.stringify(core)); changed.response.output_hash = "mh:sha256:" + "9".repeat(64);
expect(bindingHash(changed) !== b0, "changing one value → different binding_hash");

console.log("\n--- honest findings ---");
for (const f of findings) console.log("  • " + f);
console.log("\n" + (fail ? "*** CANONICALIZATION ISSUE FOUND ***" : "CANONICALIZATION: NORMALIZES ORDER, INJECTIVE ON DISTINCT VALUES, REJECTS NON-CANONICAL CBOR"));
process.exit(fail);
