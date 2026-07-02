// sha256_driver.mjs — the JS half of the Go↔JS SHA-256 parity guard.
//
// The edge runtime hand-rolls a SYNCHRONOUS SHA-256 (interpreter.js sha256Hex),
// because WebCrypto's crypto.subtle.digest is async-only and decide() must stay sync.
// Every committed conformance fixture hashes only SHORT cache keys, so a padding,
// block-boundary, or 64-bit-length bug would surface ONLY on long keys — a silent
// Go↔JS cache-key divergence in production. This driver hashes an arbitrary list of
// strings (chosen Go-side to straddle every 64-byte block / 56-byte padding boundary,
// plus long and multi-byte-UTF-8 inputs) through the SAME sha256Hex the worker runs;
// the Go side compares each digest byte-for-byte against crypto/sha256.
//
// Input  (argv[2]): a JSON file holding a JSON array of strings.
// Output (stdout):  a JSON array of lowercase-hex SHA-256 digests, index-aligned.
//
// Usage:  node sha256_driver.mjs <inputs.json>

import { readFileSync } from "node:fs";
import { sha256Hex } from "../../edge/runtime/interpreter.js";

const path = process.argv[2];
if (!path) {
  console.error("usage: node sha256_driver.mjs <inputs.json>");
  process.exit(2);
}

const inputs = JSON.parse(readFileSync(path, "utf8"));
if (!Array.isArray(inputs)) {
  console.error("input must be a JSON array of strings");
  process.exit(2);
}

const out = inputs.map((s) => sha256Hex(s));
process.stdout.write(JSON.stringify(out));
