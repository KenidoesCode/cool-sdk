import { describe, expect, it } from "vitest";
import {
  consistencyProof,
  inclusionProof,
  leafHash,
  merkleRoot,
  verifyConsistency,
  verifyInclusion,
} from "../src/index.js";

function leaves(n: number): Uint8Array[] {
  return Array.from({ length: n }, (_, i) => leafHash(new Uint8Array([i & 0xff, (i >> 8) & 0xff])));
}

describe("RFC 6962 Merkle", () => {
  it("empty tree root is SHA256 of empty input", () => {
    // SHA256("") = e3b0c442...; merkleRoot([]) must equal it.
    const root = merkleRoot([]);
    expect(Buffer.from(root).toString("hex")).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
  });

  it("single-leaf tree root equals the leaf hash", () => {
    const ls = leaves(1);
    expect(Buffer.from(merkleRoot(ls)).equals(Buffer.from(ls[0]!))).toBe(true);
  });

  it("inclusion proofs verify for every leaf across many tree sizes", () => {
    for (let n = 1; n <= 33; n++) {
      const ls = leaves(n);
      const root = merkleRoot(ls);
      for (let i = 0; i < n; i++) {
        const path = inclusionProof(ls, i);
        expect(verifyInclusion(ls[i]!, i, n, path, root)).toBe(true);
      }
    }
  });

  it("a corrupted audit path does not verify", () => {
    const ls = leaves(7);
    const root = merkleRoot(ls);
    const path = inclusionProof(ls, 3);
    expect(path.length).toBeGreaterThan(0);
    const corrupted = path.map((p, idx) => (idx === 0 ? p.map((b) => b ^ 0xff) : p));
    expect(verifyInclusion(ls[3]!, 3, 7, corrupted as Uint8Array[], root)).toBe(false);
  });

  it("inclusion against the wrong root fails", () => {
    const ls = leaves(5);
    const root = merkleRoot(ls);
    const wrong = root.map((b) => b ^ 0x01);
    const path = inclusionProof(ls, 2);
    expect(verifyInclusion(ls[2]!, 2, 5, path, wrong)).toBe(false);
  });

  it("consistency proofs verify between an old and extended tree", () => {
    for (let n = 1; n <= 16; n++) {
      const full = leaves(n);
      const fullRoot = merkleRoot(full);
      for (let m = 1; m <= n; m++) {
        const oldRoot = merkleRoot(full.slice(0, m));
        const proof = consistencyProof(full, m);
        expect(verifyConsistency(m, n, oldRoot, fullRoot, proof)).toBe(true);
      }
    }
  });

  it("a forged consistency proof (wrong old root) fails", () => {
    const full = leaves(8);
    const fullRoot = merkleRoot(full);
    const proof = consistencyProof(full, 3);
    const wrongOld = merkleRoot(full.slice(0, 4));
    expect(verifyConsistency(3, 8, wrongOld, fullRoot, proof)).toBe(false);
  });
});
