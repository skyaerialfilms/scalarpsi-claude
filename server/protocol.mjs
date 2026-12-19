// Minimal MCP server over stdio: newline-delimited JSON-RPC 2.0, no third-party dependencies.
//
// Dual-era (MCP 2026-07-28 "Versioning and Compatibility"): legacy clients open with `initialize` and get
// 2025-11-25 semantics (or the older version they ask for); modern clients send the protocol version in each
// request's _meta and may call `server/discover`. Only stdout carries protocol messages; logs go to stderr.
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { TOOLS, callTool } from "./tools.mjs";
import { ToolError } from "./paths.mjs";

const MODERN = ["2026-07-28"];
const LEGACY = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const SUPPORTED = [...MODERN, ...LEGACY];
const PV = "io.modelcontextprotocol/protocolVersion";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const SERVER_INFO = { name: "scalarpsi", title: "Scalar Ψ", version: pkg.version };

const INSTRUCTIONS = [
  "Scalar Ψ encrypts, decrypts and inspects .scalar files on the user's own computer. Everything runs locally; nothing is uploaded.",
  "Never ask the user to type a passphrase into the chat. Leave `passphrase` out (a password dialog appears on the user's screen), or use",
  "{\"source\":\"file\",\"path\":...} or {\"source\":\"env\"} when the user has set one up. Decrypt writes a new file and never returns the",
  "contents; only read the decrypted file afterwards if the user asks you to. To send a file to someone, ask for their public key (spk1:… or",
  "spk2:…) and encrypt for it: that needs no secret. Files are never overwritten. Use inspect_scalar_file first when unsure what a file is.",
].join(" ");

const SPEC_URI = "scalar://spec/v3";
const RESOURCES = [
  {
    uri: SPEC_URI,
    name: "scalar-format-v3",
    title: "The .scalar file format, version 3",
    description: "Normative specification: layout, key schedule, TQH-12 seal, passphrase policy, legacy formats, errors, recipient keys.",
    mimeType: "text/markdown",
  },
];

function capabilities() {
  return { tools: { listChanged: false }, resources: { listChanged: false, subscribe: false } };
}

class RpcError extends Error {
  constructor(code, message, data) {
    super(message);
    this.code = code;
    this.data = data;
  }
}

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

function toolResult(obj, isError = false) {
  const text = isError ? `${obj.error}: ${obj.message}` : JSON.stringify(obj, null, 2);
  const r = { content: [{ type: "text", text }], isError };
  if (!isError) r.structuredContent = JSON.parse(JSON.stringify(obj));
  else r.structuredContent = obj;
  return r;
}

export function makeHandler(ctx0) {
  const ctx = { env: process.env, ...ctx0, version: SERVER_INFO.version };
  let legacyVersion = null;

  async function handle(method, params) {
    const meta = params?._meta ?? {};
    const modern = typeof meta[PV] === "string";
    if (modern && !SUPPORTED.includes(meta[PV])) throw new RpcError(-32022, "Unsupported protocol version", { supported: SUPPORTED, requested: meta[PV] });
    const done = (result, cacheable = false) => {
      if (!modern) return result;
      const r = { resultType: "complete", ...result, _meta: { ...(result._meta ?? {}), "io.modelcontextprotocol/serverInfo": SERVER_INFO } };
      if (cacheable) Object.assign(r, { ttlMs: 3600000, cacheScope: "private" });
      return r;
    };
    switch (method) {
      case "initialize": {
        const asked = params?.protocolVersion;
        legacyVersion = LEGACY.includes(asked) ? asked : LEGACY[0];
        return { protocolVersion: legacyVersion, capabilities: capabilities(), serverInfo: SERVER_INFO, instructions: INSTRUCTIONS };
      }
      case "server/discover":
        return { resultType: "complete", supportedVersions: SUPPORTED, capabilities: capabilities(), _meta: { "io.modelcontextprotocol/serverInfo": SERVER_INFO }, instructions: INSTRUCTIONS, ttlMs: 3600000, cacheScope: "private" };
      case "ping":
        return done({});
      case "tools/list":
        return done({ tools: TOOLS }, true);
      case "tools/call": {
        const name = params?.name;
        try {
          const out = await callTool(ctx, name, params?.arguments);
          return done(toolResult(out));
        } catch (e) {
          if (e instanceof ToolError) return done(toolResult({ error: e.code, message: e.message }, true));
          process.stderr.write(`scalarpsi-mcp: ${name} failed: ${e?.stack ?? e}\n`);
          return done(toolResult({ error: "InternalError", message: String(e?.message ?? e) }, true));
        }
      }
      case "resources/list":
        return done({ resources: RESOURCES }, true);
      case "resources/templates/list":
        return done({ resourceTemplates: [] }, true);
      case "resources/read": {
        if (params?.uri !== SPEC_URI) throw new RpcError(modern ? -32602 : -32002, "Resource not found", { uri: params?.uri });
        const text = readFileSync(new URL("../vendor/SCALAR_FORMAT_v3.md", import.meta.url), "utf8");
        return done({ contents: [{ uri: SPEC_URI, mimeType: "text/markdown", text }] }, true);
      }
      default:
        throw new RpcError(-32601, `Method not found: ${method}`);
    }
  }

  return async function onMessage(msg) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      if (msg && typeof msg === "object" && ("result" in msg || "error" in msg)) return null; // a response to us: we send no requests
      return { jsonrpc: "2.0", id: msg?.id ?? null, error: { code: -32600, message: "Invalid Request" } };
    }
    const isNotification = !("id" in msg);
    if (isNotification) return null; // notifications/initialized, notifications/cancelled: nothing to do
    try {
      const result = await handle(msg.method, msg.params);
      return { jsonrpc: "2.0", id: msg.id, result };
    } catch (e) {
      if (e instanceof RpcError) return { jsonrpc: "2.0", id: msg.id, error: { code: e.code, message: e.message, ...(e.data ? { data: e.data } : {}) } };
      process.stderr.write(`scalarpsi-mcp: ${msg.method} failed: ${e?.stack ?? e}\n`);
      return { jsonrpc: "2.0", id: msg.id, error: { code: -32603, message: "Internal error" } };
    }
  };
}

export function serve(ctx) {
  // Anything printed by accident must not corrupt the protocol stream.
  console.log = (...a) => process.stderr.write(a.join(" ") + "\n");
  const onMessage = makeHandler(ctx);
  let pending = 0;
  let closed = false;
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", line => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }
    const list = Array.isArray(msg) ? msg : [msg];
    for (const m of list) {
      pending++;
      onMessage(m).then(r => r && send(r)).finally(() => {
        pending--;
        if (closed && pending === 0) process.exit(0);
      });
    }
  });
  // On end of input, finish the requests already running (a dialog may be open), then exit.
  rl.on("close", () => {
    closed = true;
    if (pending === 0) process.exit(0);
  });
}
