import { describe, expect, it } from "vitest";
import { bindingHash, coreOf, verifyReceipt } from "../src/index.js";
import type { DomainStatus, Receipt, Verdict } from "../src/index.js";
import { buildLoggedReceipts, buildReceipt, clone } from "./helpers.js";

/** The first trust domain reported as failing, in verification order. */
function firstFailingDomain(verdict: Verdict): string | null {
  for (const [name, check] of Object.entries(verdict.checks)) {
    if ((check.status as DomainStatus) === "fail") return name;
  }
  return null;
}

function mutateHex(field: string): string {
  const i = field.lastIndexOf(":") + 1;
  const ch = field[i] === "0" ? "1" : "0";
  return field.slice(0, i) + ch + field.slice(i + 1);
}

function mutateB64(field: string): string {
  const i = field.lastIndexOf(":") + 1;
  const ch = field[i] === "A" ? "B" : "A";
  return field.slice(0, i) + ch + field.slice(i + 1);
}

describe("tamper (every mutation MUST fail with a named domain)", () => {
  it("mutated input → signature fails (binding recomputed)", async () => {
    const r = clone(await buildReceipt("none"));
    r.record.request.input_hash = mutateHex(r.record.request.input_hash) as Receipt["record"]["request"]["input_hash"];
    r.binding_hash = bindingHash(coreOf(r.record));
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("signature");
  });

  it("mutated output → signature fails (binding recomputed)", async () => {
    const r = clone(await buildReceipt("none"));
    r.record.response.output_hash = mutateHex(r.record.response.output_hash) as Receipt["record"]["response"]["output_hash"];
    r.binding_hash = bindingHash(coreOf(r.record));
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("signature");
  });

  it("swapped weights_hash → signature fails", async () => {
    const r = clone(await buildReceipt("none"));
    r.record.model.weights_hash = mutateHex(r.record.model.weights_hash) as Receipt["record"]["model"]["weights_hash"];
    r.binding_hash = bindingHash(coreOf(r.record));
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("signature");
  });

  it("naive edit without fixing binding → binding fails", async () => {
    const r = clone(await buildReceipt("none"));
    r.record.response.output_hash = mutateHex(r.record.response.output_hash) as Receipt["record"]["response"]["output_hash"];
    // binding_hash left stale on purpose
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("binding");
  });

  it("injected field in core → rejected (schema/binding)", async () => {
    const r = clone(await buildReceipt("none")) as Receipt & { record: { model: Record<string, unknown> } };
    (r.record.model as Record<string, unknown>)["note"] = "operator-injected";
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("binding");
  });

  it("corrupt ML-DSA signature → signature fails", async () => {
    const r = clone(await buildReceipt("none"));
    r.record.signature.ml_dsa = mutateB64(r.record.signature.ml_dsa) as typeof r.record.signature.ml_dsa;
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("signature");
    expect(v.checks.signature.detail).toMatch(/ML-DSA-65/);
  });

  it("corrupt Ed25519 signature → signature fails", async () => {
    const r = clone(await buildReceipt("none"));
    r.record.signature.ed25519 = mutateB64(r.record.signature.ed25519) as typeof r.record.signature.ed25519;
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("signature");
    expect(v.checks.signature.detail).toMatch(/Ed25519/);
  });

  it("corrupt audit path → inclusion fails", async () => {
    const receipts = await buildLoggedReceipts(3);
    const r = clone(receipts[2]!); // tree_size 3, leaf 2 → non-empty audit path
    expect(r.inclusion!.audit_path.length).toBeGreaterThan(0);
    expect((await verifyReceipt(r)).ok).toBe(true); // sanity: valid before tamper
    r.inclusion!.audit_path[0] = mutateHex(r.inclusion!.audit_path[0]!) as (typeof r.inclusion.audit_path)[number];
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("inclusion");
  });

  it("tampered STH root → inclusion fails", async () => {
    const r = clone(await buildReceipt("memory"));
    r.sth!.root_hash = mutateHex(r.sth!.root_hash) as typeof r.sth.root_hash;
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("inclusion");
  });

  it("wrong signing key in directory → signature fails", async () => {
    const r = clone(await buildReceipt("none"));
    const entry = r.key_directory["cool-sign-2026Q2-01"]!;
    r.key_directory["cool-sign-2026Q2-01"] = {
      ...entry,
      ed25519_pub: mutateB64(entry.ed25519_pub) as typeof entry.ed25519_pub,
    };
    const v = await verifyReceipt(r);
    expect(v.ok).toBe(false);
    expect(firstFailingDomain(v)).toBe("signature");
  });
});
