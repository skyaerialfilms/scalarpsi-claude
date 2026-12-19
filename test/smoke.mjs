// Standalone smoke test (runs in the public repo too): start the server, check the core, round-trip a file.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { initialized } from "./client.mjs";

let failed = 0;
let passed = 0;
const ok = (name, cond, info = "") => {
  if (cond) passed++;
  else failed++;
  console.log(`  ${cond ? "PASS" : "FAIL"} ${name}${cond ? "" : " " + info}`);
};
const sc = r => r.structuredContent || {};

const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "scalar-smoke-")));
try {
  const c = await initialized({ args: [dir] });
  const tools = await c.request("tools/list", {});
  ok("seven tools are listed", tools.result.tools.length === 7);
  const info = await c.call("scalar_format_info", {});
  ok("the core self-test passes", sc(info).self_test && sc(info).self_test.ok === true, info.content[0].text);

  const plain = path.join(dir, "hello.txt");
  const passFile = path.join(dir, "pass.txt");
  fs.writeFileSync(plain, "hello from the smoke test\n");
  fs.writeFileSync(passFile, "correct horse battery staple\n");
  const pass = { source: "file", path: passFile };

  const enc = await c.call("encrypt_file", { input_path: plain, passphrase: pass });
  const out = sc(enc).output_path;
  ok("encrypt_file writes a .scalar file", !enc.isError && out && fs.existsSync(out), enc.content[0].text);
  const ins = await c.call("inspect_scalar_file", { path: out });
  ok("inspect_scalar_file reads the header", !ins.isError, ins.content[0].text);
  const back = path.join(dir, "back.txt");
  const dec = await c.call("decrypt_file", { input_path: out, passphrase: pass, output_path: back });
  ok("decrypt_file restores the same bytes", !dec.isError && fs.readFileSync(back).equals(fs.readFileSync(plain)), dec.content[0].text);
  ok("the plaintext never appears in the server output", !c.raw.join("\n").includes("hello from the smoke test"));
  await c.close();
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
