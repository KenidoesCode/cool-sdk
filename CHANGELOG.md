# Changelog

All notable changes to `@northwind/cool-sdk` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-06-22

First open-core release.

### Added

- `Cool` client with `complete()`: runs a pluggable backend, commits salted SHA-256
  hashes of the input, output, params, and weights (never plaintext), builds the
  `cool.inference.v1` core, computes `binding_hash` over canonical (CDE) CBOR, and
  hybrid-signs with **ML-DSA-65 (FIPS 204) + Ed25519** (both must verify).
- Optional in-memory **RFC 6962** transparency log (`log: "memory"`) producing real
  inclusion proofs and a signed tree head (STH) for demos.
- `verifyReceipt()` — the shared, offline verification core returning a structured
  per-domain verdict.
- `generateKeypair`, key-directory helpers, and the canonical core (canonical CBOR,
  multihash, hybrid sign/verify, RFC 6962 Merkle inclusion + consistency).
- Deterministic conformance-vector generator and a full test suite (round-trip,
  determinism, tamper, Merkle, schema, vectors).

### Honest scope (please read)

> TEE attestation is **mocked** (`runtime.mode = "mock"`, no hardware quote); on-chain
> anchoring is **not present** (`anchor: null`); there are **no external witnesses**
> (the single CooL self-signature on the STH is never counted as independent). The
> signature and transparency-log layers are **real**. CooL proves execution and
> integrity — **not** correctness, fairness, or safety. See
> [`cool-spec/STATUS.md`](../cool-spec/STATUS.md).

[0.1.0]: https://github.com/northwind-cipher/cool-sdk/releases/tag/v0.1.0
