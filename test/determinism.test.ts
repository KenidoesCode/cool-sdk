import { describe, expect, it } from "vitest";
import { canonicalCbor, coreOf } from "../src/index.js";
import { buildReceipt } from "./helpers.js";

describe("determinism", () => {
  it("identical inputs produce identical canonical CBOR bytes", async () => {
    const a = await buildReceipt("none");
    const b = await buildReceipt("none");
    const bytesA = canonicalCbor(coreOf(a.record));
    const bytesB = canonicalCbor(coreOf(b.record));
    expect(Buffer.from(bytesA).equals(Buffer.from(bytesB))).toBe(true);
  });

  it("identical inputs produce identical binding_hash", async () => {
    const a = await buildReceipt("none");
    const b = await buildReceipt("none");
    expect(a.binding_hash).toBe(b.binding_hash);
  });

  it("canonical CBOR is independent of key insertion order", () => {
    const x = canonicalCbor({ b: 1, a: 2, c: [3, 2, 1] });
    const y = canonicalCbor({ c: [3, 2, 1], a: 2, b: 1 });
    expect(Buffer.from(x).equals(Buffer.from(y))).toBe(true);
  });

  it("reordering record fields does not change the binding (CDE neutralizes order)", async () => {
    const r = await buildReceipt("none");
    const reordered = {
      runtime: r.record.runtime,
      response: r.record.response,
      request: r.record.request,
      model: r.record.model,
      time: r.record.time,
      record_id: r.record.record_id,
      schema: r.record.schema,
    };
    const original = canonicalCbor(coreOf(r.record));
    const shuffled = canonicalCbor(reordered);
    expect(Buffer.from(original).equals(Buffer.from(shuffled))).toBe(true);
  });
});
