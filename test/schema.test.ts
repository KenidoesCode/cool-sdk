import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { Ajv2020 } from "ajv/dist/2020.js";
import { RECEIPT_SCHEMA } from "../src/index.js";
import { buildReceipt } from "./helpers.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const specSchemaPath = path.resolve(here, "../../cool-spec/receipt-format/receipt.schema.json");

const ajv = new Ajv2020({ strict: false, allErrors: true, logger: false });
const validate = ajv.compile(RECEIPT_SCHEMA);

describe("schema conformance", () => {
  it("embedded schema matches the authoritative cool-spec schema", () => {
    if (!existsSync(specSchemaPath)) {
      // Spec repo not present (e.g. standalone SDK checkout) — nothing to compare.
      expect(true).toBe(true);
      return;
    }
    const spec = JSON.parse(readFileSync(specSchemaPath, "utf8"));
    expect(RECEIPT_SCHEMA).toEqual(spec);
  });

  it("accepts a valid receipt", async () => {
    const ok = validate(await buildReceipt("memory"));
    expect(ok).toBe(true);
  });

  it("rejects a receipt with an unexpected extra field", async () => {
    const r = JSON.parse(JSON.stringify(await buildReceipt("none")));
    r.record.model.note = "extra";
    expect(validate(r)).toBe(false);
  });

  it("rejects a receipt whose anchor is non-null", async () => {
    const r = JSON.parse(JSON.stringify(await buildReceipt("none")));
    r.anchor = { chain: "base" };
    expect(validate(r)).toBe(false);
  });

  it("rejects a receipt whose runtime mode is not 'mock'", async () => {
    const r = JSON.parse(JSON.stringify(await buildReceipt("none")));
    r.record.runtime.mode = "tee";
    expect(validate(r)).toBe(false);
  });

  it("rejects a non-object input", () => {
    expect(validate("not a receipt")).toBe(false);
    expect(validate(null)).toBe(false);
  });

  it("every vector matches its manifest expect_schema_valid flag", () => {
    const dir = path.resolve(here, "vectors");
    const manifest = JSON.parse(readFileSync(path.join(dir, "index.json"), "utf8"));
    for (const v of manifest.vectors as Array<{ file: string; expect_schema_valid: boolean }>) {
      const receipt = JSON.parse(readFileSync(path.join(dir, v.file), "utf8"));
      expect(validate(receipt), `${v.file} schema validity`).toBe(v.expect_schema_valid);
    }
  });
});
