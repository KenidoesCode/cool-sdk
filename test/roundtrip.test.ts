import { describe, expect, it } from "vitest";
import { Cool, generateKeypair, verifyReceipt } from "../src/index.js";
import { buildReceipt, logKey, signingKey } from "./helpers.js";

describe("round-trip", () => {
  it("builds, signs, and verifies a signature-only receipt (ok)", async () => {
    const receipt = await buildReceipt("none");
    const verdict = await verifyReceipt(receipt);
    expect(verdict.ok).toBe(true);
    expect(verdict.checks.binding.status).toBe("pass");
    expect(verdict.checks.signature.status).toBe("pass");
    expect(verdict.checks.inclusion.status).toBe("absent");
  });

  it("builds, signs, logs, and verifies a receipt with inclusion (ok)", async () => {
    const receipt = await buildReceipt("memory");
    const verdict = await verifyReceipt(receipt);
    expect(verdict.ok).toBe(true);
    expect(verdict.checks.inclusion.status).toBe("pass");
  });

  it("NEVER reports attestation or anchor as pass (N3)", async () => {
    for (const log of ["none", "memory"] as const) {
      const verdict = await verifyReceipt(await buildReceipt(log));
      expect(verdict.checks.attestation.status).toBe("mock");
      expect(verdict.checks.anchor.status).toBe("absent");
      expect(verdict.checks.attestation.status).not.toBe("pass");
      expect(verdict.checks.anchor.status).not.toBe("pass");
    }
  });

  it("never counts a self-signature as an independent witness (N3)", async () => {
    const verdict = await verifyReceipt(await buildReceipt("memory"));
    expect(verdict.checks.witnesses.status).toBe("absent");
    expect(verdict.checks.witnesses.detail).toMatch(/0 independent/);
    expect(verdict.checks.witnesses.detail).toMatch(/not counted/);
  });

  it("returns the model subject for the verdict header", async () => {
    const verdict = await verifyReceipt(await buildReceipt("none"));
    expect(verdict.subject?.model).toBe("acme/credit-scorer");
    expect(verdict.subject?.version).toBe("2026.06.0");
    expect(verdict.subject?.key_id).toBe("cool-sign-2026Q2-01");
  });

  it("a receipt produced with a real backend output verifies", async () => {
    const cool = new Cool({
      signing: signingKey(),
      logKey: logKey(),
      log: "memory",
      backend: ({ prompt }) => ({ output: `echo:${prompt}` }),
    });
    const { output, receipt } = await cool.complete({ model: "local/echo@1", prompt: "hello" });
    expect(output).toBe("echo:hello");
    const verdict = await verifyReceipt(receipt);
    expect(verdict.ok).toBe(true);
  });
});
