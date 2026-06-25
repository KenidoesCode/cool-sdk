// Fuzz harness: 5,000 random iterations with variation + independent invariants.
// Each iteration uses fresh random model/prompt/params/salt and asserts:
//   (a) the valid receipt verifies ok:true;
//   (b) binding_hash is identical across two independent builds of that input;
//   (c) mutating each of several random integrity-protected bytes makes
//       verification fail with a NAMED required domain (binding|signature|inclusion).
// First failure stops the run and prints the breaking input. Deterministic via seed.
import { Cool, generateKeypair, verifyReceipt } from "../dist/index.js";

const SEED = 0xc001cafe >>> 0;
const ITERS = 5000;
const MUTATIONS_PER_ITER = 4;

// mulberry32 — small deterministic PRNG so the run is reproducible from SEED.
function mulberry32(a) {
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rnd = mulberry32(SEED);
const randInt = (n) => Math.floor(rnd() * n);
const randStr = (len) => {
  const cs = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-/.@#";
  let s = "";
  for (let i = 0; i < len; i++) s += cs[randInt(cs.length)];
  return s;
};
function randParams() {
  const o = {};
  const n = randInt(4);
  for (let i = 0; i < n; i++) {
    const k = randStr(1 + randInt(6));
    const t = randInt(4);
    o[k] = t === 0 ? randInt(1000) : t === 1 ? rnd() * 100 : t === 2 ? randStr(randInt(10)) : randInt(2) === 0;
  }
  return o;
}

// Keys generated once (fuzz targets record/canonical/verify, not keygen).
const signing = generateKeypair("cool-sign-fuzz", { seed: new Uint8Array(32).fill(3) });
const logKey = generateKeypair("cool-log-fuzz-01", { seed: new Uint8Array(32).fill(5) });

const ULID_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const randUlid = () => {
  let s = "";
  for (let i = 0; i < 26; i++) s += ULID_ALPHABET[randInt(32)];
  return s;
};

function makeCool(salts, recordId, seq, time, provider) {
  let si = 0;
  return new Cool({
    signing,
    logKey,
    log: "memory",
    provider,
    backend: async ({ prompt }) => ({ output: "out:" + prompt }),
    newSalt: () => salts[si++],
    newId: () => recordId,
    seq: () => seq,
    clock: () => time,
  });
}

// Collect integrity-protected leaves (string + number). Excludes attestation,
// anchor, and STH witnesses (which are structural-only and not required to pass).
function collectTargets(receipt) {
  const targets = [];
  const walk = (obj, path) => {
    for (const [k, v] of Object.entries(obj)) {
      const p = [...path, k];
      if (typeof v === "string") targets.push({ path: p, kind: "string" });
      else if (typeof v === "number") targets.push({ path: p, kind: "number" });
      else if (v && typeof v === "object" && !Array.isArray(v)) walk(v, p);
      else if (Array.isArray(v)) v.forEach((el, i) => {
        if (typeof el === "string") targets.push({ path: [...p, i], kind: "string" });
      });
    }
  };
  walk(receipt.record, ["record"]); // signed core + signature
  targets.push({ path: ["binding_hash"], kind: "string" });
  walk(receipt.key_directory, ["key_directory"]);
  if (receipt.inclusion) {
    targets.push({ path: ["inclusion", "leaf_index"], kind: "number" });
    targets.push({ path: ["inclusion", "tree_size"], kind: "number" });
    receipt.inclusion.audit_path.forEach((_, i) =>
      targets.push({ path: ["inclusion", "audit_path", i], kind: "string" }),
    );
  }
  if (receipt.sth) {
    for (const f of ["log_id", "tree_size", "root_hash", "timestamp"])
      targets.push({ path: ["sth", f], kind: typeof receipt.sth[f] === "number" ? "number" : "string" });
    for (const f of ["ml_dsa", "ed25519", "key_id"])
      targets.push({ path: ["sth", "signature", f], kind: "string" });
  }
  return targets;
}

function clone(o) {
  return JSON.parse(JSON.stringify(o));
}
function getAt(obj, path) {
  return path.reduce((o, k) => o[k], obj);
}
function setAt(obj, path, val) {
  const parent = path.slice(0, -1).reduce((o, k) => o[k], obj);
  parent[path[path.length - 1]] = val;
}
// Mutate the DECODED value so every mutation is a genuine byte/semantic change
// (single-char base64 edits can be no-ops on decoded bytes due to unused tail bits).
function flipHexAt(s, start) {
  const i = start + randInt(s.length - start);
  return s.slice(0, i) + (s[i] === "0" ? "1" : "0") + s.slice(i + 1);
}
function mutate(receipt, target) {
  const r = clone(receipt);
  const cur = getAt(r, target.path);
  if (target.kind === "number") {
    setAt(r, target.path, cur + 1);
    return r;
  }
  let next;
  if (cur.startsWith("base64:")) {
    const b = Buffer.from(cur.slice(7), "base64");
    const i = randInt(b.length);
    b[i] = b[i] ^ 0xff; // guaranteed to change the decoded bytes
    next = "base64:" + b.toString("base64");
  } else if (cur.startsWith("mh:sha256:")) {
    next = flipHexAt(cur, 10);
  } else if (cur.startsWith("hex:")) {
    next = flipHexAt(cur, 4);
  } else {
    const i = randInt(cur.length);
    next = cur.slice(0, i) + (cur[i] === "a" ? "b" : "a") + cur.slice(i + 1);
  }
  setAt(r, target.path, next);
  return r;
}
function firstFailingDomain(verdict) {
  for (const [name, c] of Object.entries(verdict.checks)) if (c.status === "fail") return name;
  return null;
}

const tally = { iters: 0, validOk: 0, determinismOk: 0, mutTested: 0, mutCaught: 0, domains: {} };

function fail(msg, ctx) {
  console.error("\n*** FUZZ FAILURE ***");
  console.error(msg);
  console.error("breaking input:", JSON.stringify(ctx, null, 2));
  process.exit(1);
}

for (let it = 0; it < ITERS; it++) {
  const model = `${randStr(1 + randInt(8))}/${randStr(1 + randInt(8))}@${randInt(2030)}.${randInt(12)}.${randInt(9)}`;
  const prompt = randStr(randInt(64));
  const params = randParams();
  const salts = Array.from({ length: 2 }, () => "hex:" + Array.from({ length: 16 }, () => randInt(256).toString(16).padStart(2, "0")).join(""));
  const recordId = randUlid();
  const seq = randInt(2 ** 30);
  const time = "2026-06-22T10:14:07.221Z";
  const provider = "prov-" + randStr(4);
  const ctx = { iter: it, model, prompt, params, salts, recordId, seq, provider };

  const ra = (await makeCool(salts, recordId, seq, time, provider).complete({ model, prompt, params })).receipt;
  const rb = (await makeCool(salts, recordId, seq, time, provider).complete({ model, prompt, params })).receipt;

  // (b) determinism
  if (ra.binding_hash !== rb.binding_hash) fail(`binding_hash differs across builds: ${ra.binding_hash} vs ${rb.binding_hash}`, ctx);
  if (JSON.stringify(ra) !== JSON.stringify(rb)) fail("full receipt differs across identical builds", ctx);
  tally.determinismOk++;

  // (a) valid verifies
  const v = await verifyReceipt(ra);
  if (!v.ok) fail(`valid receipt did not verify: ${JSON.stringify(v.reasons)}`, ctx);
  tally.validOk++;

  // (c) mutations must fail with a named required domain
  const targets = collectTargets(ra);
  for (let m = 0; m < MUTATIONS_PER_ITER; m++) {
    const target = targets[randInt(targets.length)];
    const mutated = mutate(ra, target);
    if (JSON.stringify(mutated) === JSON.stringify(ra)) continue; // no-op mutation, skip
    const mv = await verifyReceipt(mutated);
    tally.mutTested++;
    const dom = firstFailingDomain(mv);
    if (mv.ok || !["binding", "signature", "inclusion"].includes(dom)) {
      fail(`mutation of ${target.path.join(".")} did NOT fail with a named domain (ok=${mv.ok}, domain=${dom})`, { ...ctx, target: target.path });
    }
    tally.mutCaught++;
    tally.domains[dom] = (tally.domains[dom] || 0) + 1;
  }
  tally.iters++;
  if ((it + 1) % 1000 === 0) console.log(`  ...${it + 1}/${ITERS} iterations ok`);
}

console.log("\n=== FUZZ RESULTS ===");
console.log("seed:", "0x" + SEED.toString(16));
console.log("iterations:", tally.iters, "/", ITERS);
console.log("valid receipts verified ok:true:", tally.validOk);
console.log("determinism (binding_hash + full receipt identical across 2 builds):", tally.determinismOk);
console.log("mutations tested:", tally.mutTested, "| caught (failed with named domain):", tally.mutCaught);
console.log("failing-domain distribution:", JSON.stringify(tally.domains));
console.log(tally.validOk === ITERS && tally.determinismOk === ITERS && tally.mutTested === tally.mutCaught ? "ALL INVARIANTS HELD" : "INVARIANT VIOLATION");
