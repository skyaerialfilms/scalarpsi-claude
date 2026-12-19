#!/usr/bin/env node
// Scalar Ψ MCP server (stdio). Encrypt, decrypt and inspect .scalar files from Claude, on the user's own
// computer. Usage: scalarpsi-mcp [allowed-folder ...]
//
// The core MUST load before any other module can touch globalThis.crypto (red-team RT-W1r), so this
// import comes first and nothing else is imported until the core has passed its hash check and self-tests.
import { loadCore } from "./core.mjs";

let loaded;
try {
  loaded = loadCore();
} catch (e) {
  process.stderr.write(`scalarpsi-mcp: ${e.message}\n`);
  process.exit(1);
}

const { serve } = await import("./protocol.mjs");
const { resolveRoots } = await import("./paths.mjs");

let roots;
try {
  roots = resolveRoots(process.argv.slice(2));
} catch (e) {
  process.stderr.write(`scalarpsi-mcp: ${e.message}\n`);
  process.exit(1);
}
process.stderr.write(`scalarpsi-mcp: core ${loaded.info.coreVersion}, wasm ${loaded.wasmSha256.slice(0, 16)}…, self-test passed; folders: ${roots.join(", ")}\n`);
serve({ ...loaded, roots });
