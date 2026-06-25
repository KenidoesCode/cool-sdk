// Added in response to the StrykerJS mutation report (initial 61.6%): these
// tests close the real blind spots the mutation run exposed — un-asserted
// verdict detail/reason wording, the untested external-witness threshold path,
// and thin unit coverage of the crypto/encoding primitives.
import { describe, expect, it } from "vitest";
import {
  verifyReceipt,
  generateKeypair,
  directoryFromKeypair,
  mergeDirectories,
  hybridSign,
  hybridVerify,
  mhSha256,
  multihashDigest,
  multihashFromDigest,
  isMultihash,
  sha256Bytes,
  randomSalt,
  saltedCommit,
  sthCore,
  sthSigningMessage,
} from "../src/index.js";
import {
  toHex,
  fromHex,
  toBase64,
  fromBase64,
  toHexField,
  fromHexField,
  toBase64Field,
  fromBase64Field,
  bytesEqual,
  concatBytes,
  utf8,
} from "../src/core/codec.js";
import { buildReceipt, clone, logKey } from "./helpers.js";

describe("verdict detail/reason wording (exact)", () => {
  it("valid signature-only receipt details", async () => {
    const v = await verifyReceipt(await buildReceipt("none"));
    expect(v.checks.binding.detail).toBe("recomputed from record, matches");
    expect(v.checks.signature.detail).toBe("ML-DSA-65 + Ed25519 valid (key cool-sign-2026Q2-01)");
    expect(v.checks.inclusion.detail).toBe("absent (no transparency-log proof in this receipt)");
    expect(v.checks.witnesses.detail).toBe("no STH (transparency-log proof absent)");
    expect(v.checks.attestation.detail).toBe("MOCK — no hardware quote present (planned)");
    expect(v.checks.anchor.detail).toBe("NONE — not anchored to a public chain (planned)");
    expect(v.reasons).toEqual([]);
  });

  it("valid receipt with inclusion details", async () => {
    const v = await verifyReceipt(await buildReceipt("memory"));
    expect(v.checks.inclusion.detail).toBe("leaf 0 ∈ tree(1); STH signature valid");
    expect(v.checks.witnesses.detail).toBe("0 independent (1 self-signature, not counted)");
  });

  it("signature failure wording and reason", async () => {
    const r = clone(await buildReceipt("none"));
    const e = r.key_directory["cool-sign-2026Q2-01"]!;
    r.key_directory["cool-sign-2026Q2-01"] = { ...e, ed25519_pub: toBase64Field(fromBase64Field(e.ed25519_pub).map((b) => b ^ 0xff)) as typeof e.ed25519_pub };
    const v = await verifyReceipt(r);
    expect(v.checks.signature.status).toBe("fail");
    expect(v.checks.signature.detail).toContain("FAILED — ");
    expect(v.checks.signature.detail).toContain("does not verify over core‖binding_hash");
    expect(v.reasons.some((x) => x.includes("record altered or wrong key"))).toBe(true);
  });

  it("binding failure wording (stale binding)", async () => {
    const r = clone(await buildReceipt("none"));
    r.binding_hash = ("mh:sha256:" + "0".repeat(64)) as typeof r.binding_hash;
    const v = await verifyReceipt(r);
    expect(v.checks.binding.status).toBe("fail");
    expect(v.checks.binding.detail).toContain("FAILED — recomputed ");
    expect(v.checks.binding.detail).toContain("≠ stored ");
  });

  it("inclusion failure wording (tampered root)", async () => {
    const r = clone(await buildReceipt("memory"));
    r.sth!.root_hash = ("mh:sha256:" + "0".repeat(64)) as typeof r.sth.root_hash;
    const v = await verifyReceipt(r);
    expect(v.checks.inclusion.status).toBe("fail");
    expect(v.checks.inclusion.detail).toContain("FAILED — ");
  });

  it("malformed receipt fails schema with binding+signature marked fail", async () => {
    const v = await verifyReceipt({ schema: "cool.receipt.v1", not: "a receipt" });
    expect(v.ok).toBe(false);
    expect(v.checks.binding.detail).toBe("receipt failed cool.receipt.v1 schema validation");
    expect(v.reasons.some((x) => x.startsWith("schema:"))).toBe(true);
  });
});

describe("external-witness threshold (boundary)", () => {
  async function withExternalWitness() {
    const r = clone(await buildReceipt("memory"));
    const wkey = generateKeypair("ext-witness-01", { seed: new Uint8Array(32).fill(11) });
    const sig = hybridSign(sthSigningMessage(sthCore(r.sth!)), wkey);
    r.sth!.witnesses.push({ id: "ext-witness-01", external: true, alg: sig.alg, ml_dsa: sig.ml_dsa, ed25519: sig.ed25519 });
    (r.key_directory as Record<string, unknown>)["ext-witness-01"] = wkey.directoryEntry;
    return r;
  }

  it("a valid external witness meets threshold 1 → witnesses pass (1 independent)", async () => {
    const v = await verifyReceipt(await withExternalWitness(), { witnessThreshold: 1 });
    expect(v.checks.witnesses.status).toBe("pass");
    expect(v.checks.witnesses.detail).toContain("1 independent");
  });

  it("one external witness does NOT meet threshold 2 → witnesses absent", async () => {
    const v = await verifyReceipt(await withExternalWitness(), { witnessThreshold: 2 });
    expect(v.checks.witnesses.status).toBe("absent");
  });

  it("default threshold 0 still never marks witnesses pass with only a self-signature", async () => {
    const v = await verifyReceipt(await buildReceipt("memory"));
    expect(v.checks.witnesses.status).toBe("absent");
  });

  it("an external witness with a bad co-signature is not counted", async () => {
    const r = clone(await buildReceipt("memory"));
    const wkey = generateKeypair("ext-witness-01", { seed: new Uint8Array(32).fill(11) });
    const sig = hybridSign(sthSigningMessage(sthCore(r.sth!)), wkey);
    // corrupt the witness ed25519 co-signature bytes
    const badEd = toBase64Field(fromBase64Field(sig.ed25519).map((b, i) => (i === 0 ? b ^ 0xff : b)));
    r.sth!.witnesses.push({ id: "ext-witness-01", external: true, alg: sig.alg, ml_dsa: sig.ml_dsa, ed25519: badEd });
    (r.key_directory as Record<string, unknown>)["ext-witness-01"] = wkey.directoryEntry;
    const v = await verifyReceipt(r, { witnessThreshold: 1 });
    expect(v.checks.witnesses.status).toBe("absent");
  });
});

describe("hash primitives", () => {
  it("sha256Bytes matches the FIPS empty-string digest", () => {
    expect(toHex(sha256Bytes(new Uint8Array(0)))).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });

  it("saltedCommit = mh(sha256(salt ‖ data)) and is order-sensitive", () => {
    const saltBytes = Uint8Array.from(Array.from({ length: 16 }, (_, i) => i + 1));
    const salt = toHexField(saltBytes);
    const expected = mhSha256(concatBytes(saltBytes, utf8("abc")));
    expect(saltedCommit(salt, "abc")).toBe(expected);
    // order matters: data‖salt would differ
    expect(saltedCommit(salt, "abc")).not.toBe(mhSha256(concatBytes(utf8("abc"), saltBytes)));
  });

  it("randomSalt is 16 bytes, hex-prefixed, and unpredictable", () => {
    const a = randomSalt();
    const b = randomSalt();
    expect(a).toMatch(/^hex:[0-9a-f]{32}$/);
    expect(a).not.toBe(b);
    expect(fromHexField(a).length).toBe(16);
  });
});

describe("multihash primitives", () => {
  it("mhSha256 of empty is the tagged empty digest", () => {
    expect(mhSha256(new Uint8Array(0))).toBe("mh:sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });
  it("isMultihash accepts well-formed and rejects malformed", () => {
    expect(isMultihash("mh:sha256:" + "a".repeat(64))).toBe(true);
    expect(isMultihash("mh:sha256:" + "a".repeat(63))).toBe(false);
    expect(isMultihash("mh:sha384:" + "a".repeat(64))).toBe(false);
    expect(isMultihash("sha256:" + "a".repeat(64))).toBe(false);
  });
  it("multihashFromDigest round-trips and rejects wrong length", () => {
    const d = sha256Bytes(utf8("x"));
    expect(bytesEqual(multihashDigest(multihashFromDigest(d)), d)).toBe(true);
    expect(() => multihashFromDigest(new Uint8Array(31))).toThrow();
    expect(() => multihashDigest("mh:sha256:" + "a".repeat(62))).toThrow();
    expect(() => multihashDigest("bad:" + "a".repeat(64))).toThrow();
  });
});

describe("codec primitives", () => {
  it("hex round-trips and rejects invalid", () => {
    const b = Uint8Array.from([0, 1, 2, 255, 128]);
    expect(bytesEqual(fromHex(toHex(b)), b)).toBe(true);
    expect(() => fromHex("xyz")).toThrow();
    expect(() => fromHex("abc")).toThrow(); // odd length
  });
  it("base64 round-trips", () => {
    const b = Uint8Array.from([3, 14, 159, 26, 53]);
    expect(bytesEqual(fromBase64(toBase64(b)), b)).toBe(true);
  });
  it("prefixed field codecs round-trip and require their prefix", () => {
    const b = Uint8Array.from([9, 8, 7, 6]);
    expect(bytesEqual(fromHexField(toHexField(b)), b)).toBe(true);
    expect(bytesEqual(fromBase64Field(toBase64Field(b)), b)).toBe(true);
    expect(() => fromHexField("nohexprefix")).toThrow();
    expect(() => fromBase64Field("nob64prefix")).toThrow();
    expect(toHexField(b).startsWith("hex:")).toBe(true);
    expect(toBase64Field(b).startsWith("base64:")).toBe(true);
  });
  it("bytesEqual is length- and content-sensitive", () => {
    expect(bytesEqual(Uint8Array.from([1, 2, 3]), Uint8Array.from([1, 2, 3]))).toBe(true);
    expect(bytesEqual(Uint8Array.from([1, 2, 3]), Uint8Array.from([1, 2, 4]))).toBe(false);
    expect(bytesEqual(Uint8Array.from([1, 2, 3]), Uint8Array.from([1, 2]))).toBe(false);
  });
  it("concatBytes concatenates in order", () => {
    expect(toHex(concatBytes(Uint8Array.from([1, 2]), Uint8Array.from([3]), Uint8Array.from([4, 5])))).toBe("0102030405");
  });
});

describe("hybrid sign/verify flags", () => {
  const key = generateKeypair("k", { seed: new Uint8Array(32).fill(1) });
  const msg = utf8("bind me");
  it("valid signature → both schemes ok", () => {
    const sig = hybridSign(msg, key);
    const r = hybridVerify(msg, sig, key.directoryEntry);
    expect(r).toEqual({ ok: true, mlDsaOk: true, ed25519Ok: true });
  });
  it("corrupting only ed25519 → ed25519Ok false, mlDsaOk true, ok false", () => {
    const sig = hybridSign(msg, key);
    const bad = { ...sig, ed25519: toBase64Field(fromBase64Field(sig.ed25519).map((b, i) => (i === 0 ? b ^ 0xff : b))) };
    expect(hybridVerify(msg, bad, key.directoryEntry)).toEqual({ ok: false, mlDsaOk: true, ed25519Ok: false });
  });
  it("corrupting only ml_dsa → mlDsaOk false, ed25519Ok true, ok false", () => {
    const sig = hybridSign(msg, key);
    const bad = { ...sig, ml_dsa: toBase64Field(fromBase64Field(sig.ml_dsa).map((b, i) => (i === 5 ? b ^ 0xff : b))) };
    const r = hybridVerify(msg, bad, key.directoryEntry);
    expect(r.ok).toBe(false);
    expect(r.mlDsaOk).toBe(false);
    expect(r.ed25519Ok).toBe(true);
  });
  it("verifying a different message fails", () => {
    const sig = hybridSign(msg, key);
    expect(hybridVerify(utf8("other"), sig, key.directoryEntry).ok).toBe(false);
  });
});

describe("key helpers", () => {
  it("same seed → identical public keys; different seed → different", () => {
    const a = generateKeypair("k", { seed: new Uint8Array(32).fill(2) });
    const b = generateKeypair("k", { seed: new Uint8Array(32).fill(2) });
    const c = generateKeypair("k", { seed: new Uint8Array(32).fill(3) });
    expect(a.directoryEntry).toEqual(b.directoryEntry);
    expect(a.directoryEntry.ml_dsa_pub).not.toBe(c.directoryEntry.ml_dsa_pub);
    expect(a.directoryEntry.ed25519_pub).not.toBe(c.directoryEntry.ed25519_pub);
  });
  it("rejects a wrong-length seed", () => {
    expect(() => generateKeypair("k", { seed: new Uint8Array(31) })).toThrow();
  });
  it("directoryFromKeypair and mergeDirectories key by keyId", () => {
    const a = generateKeypair("alpha", { seed: new Uint8Array(32).fill(4) });
    const b = logKey();
    expect(Object.keys(directoryFromKeypair(a))).toEqual(["alpha"]);
    expect(Object.keys(mergeDirectories(a, b)).sort()).toEqual(["alpha", "cool-log-demo-01"].sort());
  });
});
