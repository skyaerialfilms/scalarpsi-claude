// Tiny MCP client for tests: spawns the server over stdio and sends JSON-RPC requests.
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// Tests never touch the real monthly count: each run gets its own state folder unless a test sets one.
const TEST_STATE = fs.mkdtempSync(path.join(os.tmpdir(), "scalar-state-"));
process.on("exit", () => fs.rmSync(TEST_STATE, { recursive: true, force: true }));

export const SERVER = fileURLToPath(new URL("../server/index.mjs", import.meta.url));

export function start({ args = [], env = {}, server = SERVER } = {}) {
  const child = spawn(process.execPath, [server, ...args], { env: { PATH: process.env.PATH, HOME: process.env.HOME, SCALARPSI_STATE_DIR: TEST_STATE, ...env }, stdio: ["pipe", "pipe", "pipe"] });
  let buf = "";
  let stderr = "";
  const waiting = new Map();
  const raw = [];
  let nextId = 1;
  child.stdout.on("data", d => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      raw.push(line);
      const msg = JSON.parse(line);
      const w = waiting.get(msg.id);
      if (w) {
        waiting.delete(msg.id);
        w(msg);
      }
    }
  });
  child.stderr.on("data", d => (stderr += d));
  const exited = new Promise(r => child.on("exit", code => r(code)));
  const request = (method, params) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      waiting.set(id, resolve);
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) }) + "\n");
      setTimeout(() => waiting.has(id) && (waiting.delete(id), reject(new Error(`timeout waiting for ${method}; stderr: ${stderr}`))), 120000);
    });
  const sendRaw = line => child.stdin.write(line + "\n");
  const call = async (name, args) => {
    const r = await request("tools/call", { name, arguments: args });
    if (r.error) throw new Error(`${name}: JSON-RPC error ${JSON.stringify(r.error)}`);
    return r.result;
  };
  const close = async () => {
    child.stdin.end();
    return exited;
  };
  return { child, request, call, sendRaw, close, exited, raw, get stderr() { return stderr; } };
}

export async function initialized(opts) {
  const c = start(opts);
  const r = await c.request("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "scalarpsi-test", version: "1" } });
  if (r.error) throw new Error("initialize failed: " + JSON.stringify(r.error) + c.stderr);
  c.sendRaw(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }));
  return c;
}
