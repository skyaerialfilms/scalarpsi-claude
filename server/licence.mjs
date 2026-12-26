// Plans for the Claude connector, checked offline.
//
// Free (no licence): opening, checking and inspecting files is unlimited, forever. Encrypting: FREE_MONTHLY
// new files a calendar month (UTC), passphrase and X-Wing recipient files, inputs up to FREE_MAX_BYTES.
// Paid (an active Foundry or Sanctum licence): unlimited encrypting, ML-KEM-1024 (CNSA 2.0 set) recipient files,
// inputs up to SCALARPSI_MAX_BYTES.
//
// The licence is the same signed file the checkout sends buyers (licence/ crate: ML-DSA-65 + Ed25519, both
// must verify), checked here against the public keys in vendor/licence with the hash-pinned verifier. Nothing
// is sent anywhere: the monthly count lives in a small file on the user's computer (month and number only).
// Like the Foundry's plan limits, it is tied to the licence terms rather than enforced on the user's files.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { ToolError } from "./paths.mjs";

export const EXPECTED_LICENCE_WASM_SHA256 = "a97d91bd3763e49327a5ac69b1ccf38a36d652701525560ef53028a1a0eadc0e";
export const FREE_MONTHLY = 100;
export const FREE_MAX_BYTES = 250 * 1024 * 1024;
export const PRICING_URL = "https://scalarpsi.com/pricing/";

const PAID = { foundry: ["personal", "pro", "team", "founding"], sanctum: ["developer", "starter", "business", "enterprise"] };

function unset(v) {
  return v === undefined || v === null || v === "" || /^\$\{.*\}$/.test(v);
}

let verifier = null;
function loadVerifier() {
  if (verifier) return verifier;
  const dir = new URL("../vendor/licence/", import.meta.url);
  const bytes = fs.readFileSync(new URL("scalarpsi_licence_bg.wasm", dir));
  const got = createHash("sha256").update(bytes).digest("hex");
  if (got !== EXPECTED_LICENCE_WASM_SHA256) throw new Error(`LicenceVerifierUnavailable: wasm hash mismatch (got ${got})`);
  // The verifier is built as a classic script that defines `wasm_bindgen`; evaluate it in its own scope.
  const src = fs.readFileSync(new URL("scalarpsi_licence.js", dir), "utf8");
  const wb = new Function(`${src}\nreturn wasm_bindgen;`)();
  wb.initSync({ module: bytes });
  verifier = wb;
  return wb;
}

function trustedKeys(env) {
  const dir = new URL("../vendor/licence/", import.meta.url);
  let t = fs.readFileSync(new URL("trusted-production.txt", dir), "utf8");
  if (env.SCALARPSI_ACCEPT_SANDBOX_LICENCES === "1") t += "\n" + fs.readFileSync(new URL("trusted-sandbox.txt", dir), "utf8");
  return t;
}

/** The licence text from the settings, or null. */
function licenceText(env) {
  if (!unset(env.SCALARPSI_LICENCE)) return { text: env.SCALARPSI_LICENCE, from: "setting" };
  if (!unset(env.SCALARPSI_LICENCE_FILE)) {
    try {
      const st = fs.statSync(env.SCALARPSI_LICENCE_FILE);
      if (!st.isFile() || st.size > 64 * 1024) return { error: "the licence file is not a small regular file" };
      return { text: fs.readFileSync(env.SCALARPSI_LICENCE_FILE, "utf8"), from: "file" };
    } catch {
      return { error: `the licence file ${env.SCALARPSI_LICENCE_FILE} cannot be read` };
    }
  }
  return null;
}

/** Current plan: { tier: "free" | "paid", licence?, problem? }. Never throws for a bad licence: it falls back to free. */
export function currentPlan(env = process.env, now = Date.now()) {
  const src = licenceText(env);
  if (!src) return { tier: "free" };
  if (src.error) return { tier: "free", problem: src.error };
  let l;
  try {
    l = JSON.parse(loadVerifier().verifyLicence(src.text.trim(), trustedKeys(env), Math.floor(now / 1000)));
  } catch (e) {
    return { tier: "free", problem: `the licence was refused: ${String(e?.message ?? e)}` };
  }
  const summary = { product: l.product, plan: l.plan, status: l.status, expires: l.expires ? new Date(l.expires * 1000).toISOString().slice(0, 10) : "never", key_id: l.keyId };
  if (l.graceDaysLeft) summary.grace_days_left = l.graceDaysLeft;
  if (!PAID[l.product]?.includes(l.plan)) return { tier: "free", licence: summary, problem: "this licence's plan does not include the connector" };
  if (!l.active) return { tier: "free", licence: summary, problem: "the licence has expired; renew it to encrypt without the free limit" };
  return { tier: "paid", licence: summary };
}

// ── Monthly count (free plan) ─────────────────────────────────────────────

export function stateDir(env = process.env) {
  if (!unset(env.SCALARPSI_STATE_DIR)) return env.SCALARPSI_STATE_DIR;
  if (!unset(env.CLAUDE_PLUGIN_DATA)) return env.CLAUDE_PLUGIN_DATA;
  if (process.platform === "win32" && env.APPDATA) return path.join(env.APPDATA, "ScalarPsi");
  if (process.platform === "darwin") return path.join(os.homedir(), "Library", "Application Support", "ScalarPsi");
  return path.join(env.XDG_STATE_HOME || path.join(os.homedir(), ".local", "state"), "scalarpsi");
}

function month(now) {
  return new Date(now).toISOString().slice(0, 7);
}

function usageFile(env) {
  return path.join(stateDir(env), "usage.json");
}

export function usedThisMonth(env = process.env, now = Date.now()) {
  try {
    const u = JSON.parse(fs.readFileSync(usageFile(env), "utf8"));
    if (u.month === month(now) && Number.isInteger(u.encrypted) && u.encrypted >= 0) return u.encrypted;
  } catch {
    // No file yet, or unreadable: start the month at zero.
  }
  return 0;
}

export function recordEncryption(env = process.env, now = Date.now()) {
  const n = usedThisMonth(env, now) + 1;
  const dir = stateDir(env);
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = path.join(dir, `.usage.${process.pid}-${randomBytes(4).toString("hex")}.tmp`);
    fs.writeFileSync(tmp, JSON.stringify({ month: month(now), encrypted: n }) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, usageFile(env));
  } catch (e) {
    process.stderr.write(`scalarpsi-mcp: could not update the monthly count in ${dir}: ${e.message}\n`);
  }
  return n;
}

/**
 * Check, before any work, that the plan allows this encryption. `suite` is "passphrase", "xwing" or "mlkem1024".
 * Returns the plan, for the result.
 */
export function checkEncrypt({ suite, bytes, env = process.env, now = Date.now() }) {
  const plan = currentPlan(env, now);
  if (plan.tier === "paid") return plan;
  const why = plan.problem ? ` (Licence: ${plan.problem}.)` : "";
  if (suite === "mlkem1024") {
    throw new ToolError("PlanRequired", `ML-KEM-1024 (CNSA 2.0 algorithm set) recipient files need a Scalar Ψ licence. X-Wing recipient files and passphrase files work on the free plan. Opening any file is always free. Plans: ${PRICING_URL}${why}`);
  }
  if (bytes > FREE_MAX_BYTES) {
    throw new ToolError("PlanRequired", `The free plan encrypts files up to 250 MB; this one is ${bytes} bytes. A licence raises the limit. Plans: ${PRICING_URL}${why}`);
  }
  const used = usedThisMonth(env, now);
  if (used >= FREE_MONTHLY) {
    throw new ToolError("FreeLimitReached", `The free plan encrypts ${FREE_MONTHLY} files a month and this month's are used. It resets on the 1st (UTC). Opening, checking and inspecting files stay free and unlimited. A licence removes the limit: ${PRICING_URL}${why}`);
  }
  return { ...plan, used };
}

/** Plan summary for scalar_format_info and encrypt results. */
export function planSummary(env = process.env, now = Date.now()) {
  const p = currentPlan(env, now);
  if (p.tier === "paid") return { tier: "paid", licence: p.licence, encrypting: "unlimited" };
  const used = usedThisMonth(env, now);
  const out = {
    tier: "free",
    encryptions_this_month: used,
    free_monthly_limit: FREE_MONTHLY,
    remaining_this_month: Math.max(0, FREE_MONTHLY - used),
    free_max_file_bytes: FREE_MAX_BYTES,
    opening_files: "free and unlimited",
    plans: PRICING_URL,
  };
  if (p.licence) out.licence = p.licence;
  if (p.problem) out.licence_problem = p.problem;
  return out;
}
