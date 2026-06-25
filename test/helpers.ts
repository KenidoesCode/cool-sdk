/**
 * Shared test helpers: deterministic keypairs and receipt construction so tests
 * are reproducible without depending on randomness or wall-clock time.
 */
import { Cool, generateKeypair } from "../src/index.js";
import type { HexField, KeyPair, Receipt } from "../src/index.js";

export const SIGN_SEED = new Uint8Array(32).fill(7);
export const LOG_SEED = new Uint8Array(32).fill(9);

export function signingKey(): KeyPair {
  return generateKeypair("cool-sign-2026Q2-01", { seed: SIGN_SEED });
}

export function logKey(): KeyPair {
  return generateKeypair("cool-log-demo-01", { seed: LOG_SEED });
}

/** A deterministic salt stream (NOT random) for reproducible test receipts. */
export function deterministicSalts(label = "test"): () => HexField {
  let n = 0;
  return () => {
    const hex = Buffer.from(`${label}:${n++}`.padEnd(16, "."), "utf8").subarray(0, 16).toString("hex");
    return `hex:${hex}` as HexField;
  };
}

const IDS = [
  "01J6XR7K8M2Q3N5P7R9TVWXYZ0",
  "01J6XR7K8M2Q3N5P7R9TVWXYZ1",
  "01J6XR7K8M2Q3N5P7R9TVWXYZ2",
];

/** Build a Cool client with all nondeterministic inputs pinned. */
export function deterministicCool(log: "memory" | "none", output = "DECLINED: score 612"): Cool {
  let id = 0;
  let seq = 1048576;
  return new Cool({
    signing: signingKey(),
    logKey: logKey(),
    log,
    provider: "mock-local",
    backend: async () => ({ output }),
    newSalt: deterministicSalts(),
    newId: () => IDS[id++ % IDS.length]!,
    seq: () => seq++,
    clock: () => "2026-06-22T10:14:07.221Z",
  });
}

/** Produce one deterministic receipt. */
export async function buildReceipt(log: "memory" | "none" = "none"): Promise<Receipt> {
  const cool = deterministicCool(log);
  const { receipt } = await cool.complete({
    model: "acme/credit-scorer@2026.06.0",
    prompt: "applicant_id=4471; income=52000",
    params: { temperature: 0, seed: 7 },
  });
  return receipt;
}

/**
 * Build `n` logged receipts from one log. The last one has a non-empty audit
 * path (useful for corrupting inclusion proofs in tamper tests).
 */
export async function buildLoggedReceipts(n = 3): Promise<Receipt[]> {
  const cool = deterministicCool("memory");
  const out: Receipt[] = [];
  for (let i = 0; i < n; i++) {
    const { receipt } = await cool.complete({
      model: "acme/credit-scorer@2026.06.0",
      prompt: `applicant_${i}`,
      params: { temperature: 0, seed: i },
    });
    out.push(receipt);
  }
  return out;
}

/** Deep clone a receipt (for tamper tests). */
export function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}
