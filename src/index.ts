/**
 * @northwind/cool-sdk — CooL (Cryptographic Observability and On-chain Ledger).
 *
 * Turn one AI call into a signed, self-verifying, offline-verifiable receipt.
 *
 * What this library proves: WHAT was computed (which model, on which committed
 * input, producing which committed output, and when) and that the record is
 * UNFORGED (hybrid ML-DSA-65 + Ed25519 signature; optional RFC 6962 inclusion).
 * What it does NOT prove: that the output is correct, fair, unbiased, safe, or
 * policy-compliant. See cool-spec/STATUS.md for the honest per-domain status:
 * signature = REAL, transparency log = REAL, witnesses = structural only (no
 * external), TEE attestation = MOCK, on-chain anchor = PLANNED/absent.
 */

// Primary client + verification.
export { Cool } from "./cool.js";
export type {
  CoolOptions,
  CompleteRequest,
  CompleteResult,
  ModelBackend,
  ModelBackendArgs,
  BackendResult,
} from "./cool.js";

export { verifyReceipt } from "./core/verify.js";

// Key management.
export { generateKeypair, directoryFromKeypair, mergeDirectories } from "./core/keys.js";
export type { GenerateKeypairOptions } from "./core/keys.js";

// Canonical core — exported so interoperable tools can reproduce the bytes.
export { canonicalCbor, jsonProjection } from "./core/canonical.js";
export { mhSha256, multihashDigest, multihashFromDigest, isMultihash } from "./core/multihash.js";
export { sha256Bytes, randomSalt, saltedCommit } from "./core/hash.js";
export { hybridSign, hybridVerify, SIGNATURE_ALG } from "./core/sign.js";
export {
  leafHash,
  nodeHash,
  merkleRoot,
  inclusionProof,
  rootFromInclusionProof,
  verifyInclusion,
  consistencyProof,
  verifyConsistency,
} from "./core/merkle.js";
export { MemoryLog } from "./core/log-memory.js";
export type { AppendResult } from "./core/log-memory.js";
export {
  coreOf,
  bindingHash,
  recordSigningMessage,
  recordLeafData,
  sthCore,
  sthSigningMessage,
} from "./core/record.js";

// The authoritative schema (embedded copy of cool-spec's receipt.schema.json).
export { RECEIPT_SCHEMA } from "./schema.js";

// All public types.
export type {
  Multihash,
  HexField,
  Base64Field,
  SignatureAlg,
  SignatureBlock,
  DirectoryEntry,
  KeyDirectory,
  RecordTime,
  RecordModel,
  RecordRequest,
  RecordResponse,
  RecordRuntime,
  InferenceCore,
  SignedRecord,
  Inclusion,
  Witness,
  STH,
  STHCore,
  Attestation,
  Receipt,
  KeyPair,
  DomainStatus,
  DomainCheck,
  VerdictChecks,
  VerdictSubject,
  Verdict,
  VerifyOptions,
} from "./types.js";
