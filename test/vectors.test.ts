import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { verifyReceipt } from "../src/index.js";
import type { DomainStatus, Verdict } from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const vectorsDir = path.resolve(here, "vectors");

interface VectorMeta {
  file: string;
  kind: "valid" | "tampered";
  expect_ok: boolean;
  expect_inclusion?: boolean;
  expect_fail_domain?: string;
}

interface Manifest {
  vectors: VectorMeta[];
}

const manifest: Manifest = JSON.parse(readFileSync(path.join(vectorsDir, "index.json"), "utf8"));

function firstFailingDomain(verdict: Verdict): string | null {
  for (const [name, check] of Object.entries(verdict.checks)) {
    if ((check.status as DomainStatus) === "fail") return name;
  }
  return null;
}

describe("conformance vectors", () => {
  it("the manifest lists at least one valid and the full tamper set", () => {
    const valid = manifest.vectors.filter((v) => v.kind === "valid");
    const tampered = manifest.vectors.filter((v) => v.kind === "tampered");
    expect(valid.length).toBeGreaterThanOrEqual(2);
    expect(tampered.length).toBeGreaterThanOrEqual(8);
  });

  for (const meta of JSON.parse(readFileSync(path.join(vectorsDir, "index.json"), "utf8")).vectors as VectorMeta[]) {
    it(`${meta.kind}: ${meta.file}`, async () => {
      const receipt = JSON.parse(readFileSync(path.join(vectorsDir, meta.file), "utf8"));
      const verdict = await verifyReceipt(receipt);
      expect(verdict.ok).toBe(meta.expect_ok);

      if (meta.kind === "tampered") {
        expect(firstFailingDomain(verdict)).toBe(meta.expect_fail_domain);
      }
      if (meta.expect_inclusion) {
        expect(verdict.checks.inclusion.status).toBe("pass");
      }

      // N3 invariant on every vector: attestation/anchor are never a pass.
      expect(verdict.checks.attestation.status).not.toBe("pass");
      expect(verdict.checks.anchor.status).not.toBe("pass");
    });
  }
});
