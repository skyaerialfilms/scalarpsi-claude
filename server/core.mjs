// Loads the Scalar Ψ Rust core (compiled to WebAssembly) for the MCP server.
//
// This module MUST be the first thing the server imports (red-team RT-W1r): the core captures
// crypto.getRandomValues when its JavaScript glue is first evaluated, so nothing may run before it that
// could replace globalThis.crypto. index.mjs imports this file before anything else.
//
// The wasm's SHA-256 is pinned (scripts/sync-core.sh keeps it in step with js/pkg), and the core's
// known-answer self-tests must pass, or the server refuses to start. There is no JavaScript fallback for
// any cryptography: every encrypt, decrypt and key operation runs in the audited Rust core.
import { initSync } from "../vendor/core/scalarpsi_core.js";
import * as core from "../vendor/core/scalarpsi_core.js";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

export const EXPECTED_WASM_SHA256 = "3281d63af7bd3cebae9ed8aa686aac2a2a0cec95389e9411c0fbdd7850ed78cd";

let loaded = null;

export function loadCore() {
  if (loaded) return loaded;
  if (typeof WebAssembly !== "object") throw new Error("CoreUnavailable: this Node.js has no WebAssembly");
  if (!globalThis.crypto?.getRandomValues) throw new Error("CoreUnavailable: crypto.getRandomValues is missing (Node.js 20 or later is required)");
  const bytes = readFileSync(new URL("../vendor/core/scalarpsi_core_bg.wasm", import.meta.url));
  const got = createHash("sha256").update(bytes).digest("hex");
  if (got !== EXPECTED_WASM_SHA256) throw new Error(`CoreUnavailable: wasm hash mismatch (got ${got}, expected ${EXPECTED_WASM_SHA256})`);
  initSync({ module: bytes });
  const selfTest = core.selfTest();
  if (!selfTest.ok) {
    throw new Error("CoreUnavailable: known-answer self-test failed: " + selfTest.checks.filter(c => !c.ok).map(c => c.name).join(", "));
  }
  const info = core.coreInfo();
  if (!info.rngSelfTest) throw new Error("CoreUnavailable: random source self-test failed");
  loaded = { core, wasmSha256: got, info, selfTest };
  return loaded;
}
