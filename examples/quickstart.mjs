// CooL SDK quickstart — one AI call → a signed, self-verifying receipt.
// Run:  npm run build && node examples/quickstart.mjs
//
// Proves WHAT was computed and that the record is unforged. Proves NOTHING
// about whether the output is correct, fair, or safe. See cool-spec/STATUS.md.
import { Cool, verifyReceipt, generateKeypair } from "@northwind/cool-sdk";

const cool = new Cool({
  signing: generateKeypair("cool-sign-2026Q2-01"),
  backend: async ({ prompt }) => ({ output: `DECLINED: insufficient history for "${prompt}"` }),
  log: "memory", // real RFC 6962 inclusion proof + STH for the demo
});

const { output, receipt } = await cool.complete({
  model: "acme/credit-scorer@2026.06.0",
  prompt: "applicant #4471",
  params: { temperature: 0, seed: 7 },
});

const verdict = await verifyReceipt(receipt); // offline, self-contained
console.log("output :", output);
console.log("ok     :", verdict.ok);
console.log("checks :", Object.fromEntries(Object.entries(verdict.checks).map(([k, c]) => [k, c.status])));
console.log("note   : attestation is MOCK and anchor is ABSENT — never shown as verified.");
