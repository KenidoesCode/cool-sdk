// RFC 6962 cross-check:
//  (A) against the canonical transparency-dev/merkle published reference vectors
//      (the industry-standard RFC 6962 test tree: 8 leaves, known leaf hashes,
//      known roots for sizes 0..8) — NOT our own outputs.
//  (B) against an INDEPENDENT, separately-coded RFC 6962 implementation over
//      thousands of random trees (root, inclusion, consistency).
import { sha256 } from "@noble/hashes/sha2";
import {
  leafHash,
  merkleRoot,
  inclusionProof,
  verifyInclusion,
  consistencyProof,
  verifyConsistency,
} from "../dist/index.js";

const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const toHex = (b) => Buffer.from(b).toString("hex");
let bad = 0;

// ---- Published reference vectors (transparency-dev/merkle/testonly) ----
const LEAVES_HEX = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"];
const LEAF_HASHES = [
  "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
  "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
  "0298d122906dcfc10892cb53a73992fc5b9f493ea4c9badb27b791b4127a7fe7",
  "07506a85fd9dd2f120eb694f86011e5bb4662e5c415a62917033d4a9624487e7",
  "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
  "4271a26be0d8a84f0bd54c8c302e7cb3a3b5d1fa6780a40bcce2873477dab658",
  "b08693ec2e721597130641e8211e7eedccb4c26413963eee6c1e2ed16ffb1a5f",
  "46f6ffadd3d06a09ff3c5860d2755c8b9819db7df44251788c7d8e3180de8eb1",
];
const ROOTS = [
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", // size 0 (empty)
  "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d", // 1
  "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125", // 2
  "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77", // 3
  "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7", // 4
  "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4", // 5
  "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef", // 6
  "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c", // 7
  "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328", // 8
];

const leaves = LEAVES_HEX.map(hex);
const leafHashes = leaves.map(leafHash);

console.log("=== (A) RFC 6962 published reference vectors (transparency-dev) ===");

// Leaf hashes
let lh = 0;
for (let i = 0; i < 8; i++) if (toHex(leafHashes[i]) === LEAF_HASHES[i]) lh++;
console.log(`  leaf hashes:  ${lh}/8 match published`);
if (lh !== 8) bad = 1;

// Roots for sizes 0..8
let rootMatch = 0;
for (let n = 0; n <= 8; n++) {
  const got = toHex(merkleRoot(leafHashes.slice(0, n)));
  if (got === ROOTS[n]) rootMatch++;
  else { bad = 1; console.log(`  root[size=${n}] MISMATCH got=${got} want=${ROOTS[n]}`); }
}
console.log(`  roots:        ${rootMatch}/9 match published (sizes 0..8)`);

// Inclusion proofs verify against the published roots
let incOk = 0, incTot = 0;
for (let n = 1; n <= 8; n++) {
  for (let i = 0; i < n; i++) {
    incTot++;
    const proof = inclusionProof(leafHashes.slice(0, n), i);
    if (verifyInclusion(leafHashes[i], i, n, proof, hex(ROOTS[n]))) incOk++;
    else { bad = 1; console.log(`  inclusion (leaf ${i}, size ${n}) FAILED`); }
  }
}
console.log(`  inclusion:    ${incOk}/${incTot} verify against published roots`);

// Consistency proofs verify between published roots
let conOk = 0, conTot = 0;
for (let n = 1; n <= 8; n++) {
  for (let m = 1; m <= n; m++) {
    conTot++;
    const proof = consistencyProof(leafHashes.slice(0, n), m);
    if (verifyConsistency(m, n, hex(ROOTS[m]), hex(ROOTS[n]), proof)) conOk++;
    else { bad = 1; console.log(`  consistency (m=${m}, n=${n}) FAILED`); }
  }
}
console.log(`  consistency:  ${conOk}/${conTot} verify between published roots`);

// ---- (B) Independent implementation, random trees ----
// Independent RFC 6962 root, coded separately from src/core/merkle.ts.
function refRoot(hashes) {
  const n = hashes.length;
  if (n === 0) return sha256(new Uint8Array(0));
  if (n === 1) return hashes[0];
  let k = 1;
  while (k * 2 < n) k *= 2;
  const node = (l, r) => sha256(Uint8Array.from([0x01, ...l, ...r]));
  return node(refRoot(hashes.slice(0, k)), refRoot(hashes.slice(k)));
}
// Independent inclusion cross-check: our inclusion proof must reconstruct to a
// root computed by the INDEPENDENT refRoot (not by our own merkleRoot).

const xs = (() => { let s = 0x12345678 >>> 0; return () => { s ^= s << 13; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; }; })();
const randInt = (n) => Math.floor(xs() * n);

console.log("\n=== (B) Independent RFC 6962 implementation, random trees ===");
let trees = 0, rootCmp = 0, inclCmp = 0, consCmp = 0;
for (let t = 0; t < 3000; t++) {
  const n = 1 + randInt(260);
  const ls = Array.from({ length: n }, () => leafHash(Uint8Array.from(Array.from({ length: 1 + randInt(8) }, () => randInt(256)))));
  trees++;
  // root: ours vs independent
  const ours = toHex(merkleRoot(ls));
  const ref = toHex(refRoot(ls));
  if (ours === ref) rootCmp++;
  else { bad = 1; console.log(`  root mismatch at size ${n}: ours=${ours} ref=${ref}`); break; }
  // inclusion: our proof must verify against the INDEPENDENT root
  const i = randInt(n);
  const proof = inclusionProof(ls, i);
  if (verifyInclusion(ls[i], i, n, proof, hex(ref))) inclCmp++;
  else { bad = 1; console.log(`  inclusion vs independent root failed (leaf ${i}, size ${n})`); break; }
  // consistency: between independent roots of size m and n
  const m = 1 + randInt(n);
  const refOld = hex(toHex(refRoot(ls.slice(0, m))));
  const cproof = consistencyProof(ls, m);
  if (verifyConsistency(m, n, refOld, hex(ref), cproof)) consCmp++;
  else { bad = 1; console.log(`  consistency vs independent roots failed (m=${m}, n=${n})`); break; }
}
console.log(`  random trees: ${trees} | root matches: ${rootCmp} | inclusion-vs-indep-root: ${inclCmp} | consistency-vs-indep-roots: ${consCmp}`);

// negative: tamper one path node → inclusion must fail
const tn = 7, ti = 3;
const badPath = inclusionProof(leafHashes.slice(0, tn), ti).map((x, k) => (k === 0 ? x.map((b) => b ^ 0xff) : x));
const negOk = !verifyInclusion(leafHashes[ti], ti, tn, badPath, hex(ROOTS[tn]));
console.log(`  negative (corrupted path rejected): ${negOk ? "PASS" : "FAIL"}`);
if (!negOk) bad = 1;

console.log("\n" + (bad ? "*** RFC 6962 CROSS-CHECK FAILURES ***" : "RFC 6962: MATCHES PUBLISHED VECTORS AND INDEPENDENT IMPLEMENTATION"));
process.exit(bad);
