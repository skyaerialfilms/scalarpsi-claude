// The connector's tools. Every cryptographic step runs in the Rust core (core.mjs). Tools take file paths,
// never file contents, and never return decrypted bytes or secrets: decrypted data goes to a new file with
// owner-only permissions, so the plaintext does not enter the conversation unless the person chooses to
// open that file in Claude afterwards.
import fs from "node:fs";
import path from "node:path";
import { ToolError, inputFile, outputFile, freeName, readFile, writeNewFile, maxBytes } from "./paths.mjs";
import { getPassphrase, SOURCES } from "./passphrase.mjs";
import { checkEncrypt, recordEncryption, planSummary, FREE_MONTHLY } from "./licence.mjs";

const PREFIX_BYTES = 4096;

const passphraseSchema = {
  type: "object",
  description:
    "Where the passphrase comes from. Never ask the user to type a passphrase into the chat. " +
    "\"prompt\" (default): a password dialog on the user's screen. \"file\": first line of a file at `path`. " +
    "\"env\": the passphrase saved in the connector's settings. \"inline\": only if the user started the server with inline passphrases allowed.",
  properties: {
    source: { type: "string", enum: SOURCES, default: "prompt" },
    path: { type: "string", description: "For source \"file\": path of the passphrase file." },
    value: { type: "string", description: "For source \"inline\" only. Avoid: the value is stored in the chat." },
  },
  additionalProperties: false,
};

const suiteSchema = {
  type: "string",
  enum: ["xwing", "mlkem1024"],
  description: "\"xwing\": X-Wing hybrid (ML-KEM-768 + X25519), the default. \"mlkem1024\": ML-KEM-1024 with SHA-384 (CNSA 2.0 algorithm set).",
};

export const TOOLS = [
  {
    name: "inspect_scalar_file",
    title: "Inspect a .scalar file",
    description:
      "Read the public header of a file and say whether it is a Scalar Ψ (.scalar) file, which format version and mode " +
      "(passphrase, X-Wing recipient, ML-KEM-1024 recipient, or pre-v3), the key-derivation rounds, payload size, the recipient key " +
      "fingerprint, and whether it is bound to a Sanctum tenant. Needs no passphrase or key and decrypts nothing.",
    annotations: { title: "Inspect a .scalar file", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: { path: { type: "string", description: "Path of the file to inspect." } },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "encrypt_file",
    title: "Encrypt a file to .scalar",
    description:
      "Encrypt a file into a new .scalar v3 file, locally. Either for a recipient's public key (spk1:… or spk2:…, no secret needed, " +
      "only the holder of the matching key file can open it) or with a passphrase (asked for in a dialog on the user's screen by default). " +
      "Writes a new file and never overwrites; the original file is left unchanged. Free plan: 100 new files a month up to 250 MB, " +
      "passphrase and X-Wing; a Scalar Ψ licence removes the limit and adds ML-KEM-1024. Opening files is always free.",
    annotations: { title: "Encrypt a file to .scalar", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        input_path: { type: "string", description: "File to encrypt." },
        output_path: { type: "string", description: "New file to write. Default: the input path plus \".scalar\" (a free name is chosen if taken)." },
        recipient_public_key: { type: "string", description: "Recipient's public key text (spk1:… X-Wing or spk2:… ML-KEM-1024). Public keys are not secret." },
        recipient_public_key_file: { type: "string", description: "Path of a text file holding the recipient's public key, instead of recipient_public_key." },
        passphrase: passphraseSchema,
        store_file_name: { type: "boolean", default: true, description: "Store the original file name inside the encryption so it is restored on decrypt." },
        media_type: { type: "string", description: "Optional media type stored inside the encryption, e.g. text/plain." },
        tqh_identity: { type: "string", description: "Identity bound into the file's TQH-12 seal (1-64 characters). Default \"Ψ12\"." },
      },
      required: ["input_path"],
      additionalProperties: false,
    },
  },
  {
    name: "decrypt_file",
    title: "Decrypt a .scalar file",
    description:
      "Decrypt a .scalar file (v3, or any older version) locally into a new file readable only by the user. Passphrase files: " +
      "the passphrase is asked for in a dialog by default. Recipient files: give key_file; the dialog then asks for the key file's passphrase. " +
      "Returns the format, stored name and size, and the TQH-12 seal check, never the decrypted contents.",
    annotations: { title: "Decrypt a .scalar file", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        input_path: { type: "string", description: ".scalar file to decrypt." },
        output_path: { type: "string", description: "New file to write. Default: the name stored in the file, in the same folder (a free name is chosen if taken)." },
        key_file: { type: "string", description: "For recipient files: path of the user's Scalar Ψ key file." },
        passphrase: passphraseSchema,
        try_as_older_file: { type: "boolean", default: false, description: "Open explicitly as a pre-v3 file. Only for the rare old file refused as \"UnsupportedVersion\"." },
      },
      required: ["input_path"],
      additionalProperties: false,
    },
  },
  {
    name: "verify_scalar_file",
    title: "Check a .scalar file opens",
    description:
      "Check that a .scalar file opens with the given passphrase or key file and that its TQH-12 seal matches, without writing " +
      "anything. Returns the format, stored name, media type and size, never the contents.",
    annotations: { title: "Check a .scalar file opens", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        input_path: { type: "string", description: ".scalar file to check." },
        key_file: { type: "string", description: "For recipient files: path of the user's key file." },
        passphrase: passphraseSchema,
      },
      required: ["input_path"],
      additionalProperties: false,
    },
  },
  {
    name: "create_recipient_key",
    title: "Create a recipient key",
    description:
      "Create a new post-quantum recipient key pair. The private part is saved in a new key file protected by a passphrase " +
      "(asked twice in a dialog by default). Returns the public key text to share and its 28-digit fingerprint. Losing the key file " +
      "or its passphrase means files sent to this key can never be opened.",
    annotations: { title: "Create a recipient key", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        suite: suiteSchema,
        key_file: { type: "string", description: "New key file to write. Default: scalar-key-<fingerprint>.scalar in the first allowed folder." },
        passphrase: passphraseSchema,
      },
      additionalProperties: false,
    },
  },
  {
    name: "show_public_key",
    title: "Show a public key and fingerprint",
    description:
      "Check a public key (spk1:… or spk2:…) and show its suite and 28-digit fingerprint, so two people can compare it aloud. " +
      "Or give a key file to show the public key to share for it (the key file's passphrase is asked for in a dialog).",
    annotations: { title: "Show a public key and fingerprint", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        public_key: { type: "string", description: "Public key text to check." },
        key_file: { type: "string", description: "The user's key file, to show its public key." },
        passphrase: passphraseSchema,
      },
      additionalProperties: false,
    },
  },
  {
    name: "scalar_format_info",
    title: "Scalar Ψ format and core status",
    description:
      "Show the .scalar v3 format parameters, the version and pinned hash of the encryption core this connector runs, its known-answer " +
      "self-test results, and the folders the connector may use. The full specification is the resource scalar://spec/v3.",
    annotations: { title: "Scalar Ψ format and core status", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

const ORDER = new Map(TOOLS.map((t, i) => [t.name, i]));

function coreCall(fn) {
  try {
    return fn();
  } catch (e) {
    const msg = String(e?.message ?? e);
    const m = /^([A-Za-z]+): ?(.*)$/s.exec(msg);
    throw new ToolError(m ? m[1] : "CoreError", m ? m[2] || msg : msg);
  }
}

function suiteOfKind(kind) {
  if (kind === "v3-recipient-xwing") return "xwing";
  if (kind === "v3-recipient-mlkem1024") return "mlkem1024";
  return null;
}

function inspectBytes(core, bytes, size) {
  return core.inspectFile(bytes.subarray(0, Math.min(bytes.length, PREFIX_BYTES)), size);
}

function describeInspection(i) {
  const mode = {
    "v3-passphrase": "passphrase (PBKDF2-HMAC-SHA256, AES-256-GCM)",
    "v3-recipient-xwing": "recipient key: X-Wing (ML-KEM-768 + X25519), AES-256-GCM",
    "v3-recipient-mlkem1024": "recipient key: ML-KEM-1024 + SHA-384 (CNSA 2.0 algorithm set), AES-256-GCM",
    legacy: "made before v3 (v1 to v2.1.3), decrypt only; passphrase and wallet files look the same from outside",
    "not-scalar": "not a Scalar Ψ file",
    "unsupported-version": "a Scalar Ψ format version this core does not read",
    damaged: "starts like a Scalar Ψ file but the header is invalid or the file is cut short",
  }[i.kind];
  return mode;
}

function seal(tqh) {
  if (!tqh) return null;
  return { verified: tqh.verified === true, winding_number: tqh.windingNumber, spectral_entropy_bits: Number(tqh.spectralEntropy.toFixed(4)), seal_base12: tqh.sealDodeca };
}

function defaultDecryptName(core, inputPath, storedName) {
  const dir = path.dirname(inputPath);
  const clean = storedName ? core.cleanFileName(path.basename(storedName)) : undefined;
  if (clean) return path.join(dir, clean);
  const b = path.basename(inputPath);
  const stem = b.toLowerCase().endsWith(".scalar") && b.length > 7 ? b.slice(0, -7) : b + ".decrypted";
  return path.join(dir, core.cleanFileName(stem) ?? "decrypted");
}

async function openKey(ctx, keyFileArg, passphrase) {
  const kf = inputFile(ctx.roots, keyFileArg, 1 << 20);
  const p = await getPassphrase(passphrase, { roots: ctx.roots, purpose: `Unlock the Scalar Ψ key file "${path.basename(kf.path)}".` });
  const kp = coreCall(() => ctx.core.openKeyFile(readFile(kf), p.value));
  return { kp, keyFile: kf.path, source: p.source };
}

/** Opens a file in memory. Returns the core's Opened object plus how it was unlocked. Caller wipes `data`. */
async function openFile(ctx, args, verb) {
  const f = inputFile(ctx.roots, args.input_path);
  const bytes = readFile(f);
  const i = inspectBytes(ctx.core, bytes, f.size);
  if (i.kind === "not-scalar") throw new ToolError("NotScalar", `${f.path} is not a Scalar Ψ file`);
  if (i.kind === "damaged") throw new ToolError("Damaged", `${f.path}: ${i.problem}`);
  if (i.kind === "unsupported-version" && !args.try_as_older_file) {
    throw new ToolError("UnsupportedVersion", `${f.path} is tagged with format version ${i.version}. If it is an old file made before v3, retry with try_as_older_file: true`);
  }
  if (i.contextBound) throw new ToolError("ContextRequired", `${f.path} is bound to a Sanctum tenant and opens only through that tenant's Sanctum agent`);
  const suite = suiteOfKind(i.kind);
  if (suite) {
    if (!args.key_file) throw new ToolError("KeyFileRequired", `${f.path} is a recipient file (key fingerprint ${i.keyFingerprint}). Give key_file: the matching Scalar Ψ key file`);
    const { kp, source } = await openKey(ctx, args.key_file, args.passphrase);
    try {
      if (kp.suite !== suite) throw new ToolError("WrongRecipient", `The key file is a ${kp.suite} key, but the file was encrypted for a ${suite} key (fingerprint ${i.keyFingerprint})`);
      if (kp.keyFingerprint !== i.keyFingerprint) throw new ToolError("WrongRecipient", `This file was encrypted for key ${i.keyFingerprint}, not for this key file (${kp.keyFingerprint})`);
      const o = coreCall(() => ctx.core.decryptAsRecipient(suite, bytes, kp.seed));
      return { o, file: f, unlockedWith: `key file (passphrase from ${source})` };
    } finally {
      kp.seed.fill(0);
    }
  }
  if (args.key_file) throw new ToolError("InvalidArgument", "This is a passphrase file; key_file is only for recipient files");
  const p = await getPassphrase(args.passphrase, { roots: ctx.roots, purpose: `${verb} "${path.basename(f.path)}".` });
  const o = coreCall(() => (args.try_as_older_file ? ctx.core.decryptLegacyPassphrase(bytes, p.value) : ctx.core.decryptPassphrase(bytes, p.value)));
  return { o, file: f, unlockedWith: `passphrase from ${p.source}` };
}

function openedSummary(o) {
  return {
    format: o.format,
    stored_name: o.name ?? null,
    media_type: o.mediaType ?? null,
    bytes: o.data.length,
    tqh_identity: o.tqhIdentity ?? null,
    tqh12_seal: seal(o.tqh),
    legacy_note: o.format.startsWith("legacy") ? "Older file: its header was not authenticated. Re-encrypting it as v3 is recommended." : undefined,
  };
}

const handlers = {
  async inspect_scalar_file(ctx, args) {
    const f = inputFile(ctx.roots, args.path, Number.MAX_SAFE_INTEGER);
    const fd = fs.openSync(f.path, "r");
    const buf = new Uint8Array(Math.min(PREFIX_BYTES, f.size));
    try {
      fs.readSync(fd, buf, 0, buf.length, 0);
    } finally {
      fs.closeSync(fd);
    }
    const i = ctx.core.inspectFile(buf, f.size);
    const out = { path: f.path, file_bytes: f.size, kind: i.kind, description: describeInspection(i) };
    if (i.version !== undefined) out.format_version = i.version;
    if (i.kdfIterations) out.pbkdf2_iterations = i.kdfIterations;
    if (i.payloadBytes !== undefined) out.encrypted_payload_bytes = i.payloadBytes;
    if (i.keyFingerprint) out.recipient_key_fingerprint = i.keyFingerprint;
    if (i.contextBound !== undefined) out.sanctum_tenant_bound = i.contextBound;
    if (i.problem) out.problem = i.problem;
    if (suiteOfKind(i.kind)) out.opens_with = "the key file whose fingerprint matches recipient_key_fingerprint";
    else if (i.kind === "v3-passphrase" || i.kind === "legacy") out.opens_with = "its passphrase";
    return out;
  },

  async encrypt_file(ctx, args) {
    const f = inputFile(ctx.roots, args.input_path);
    const hasKey = !!(args.recipient_public_key || args.recipient_public_key_file);
    if (args.recipient_public_key && args.recipient_public_key_file) throw new ToolError("InvalidArgument", "Give recipient_public_key or recipient_public_key_file, not both");
    if (hasKey && args.passphrase) throw new ToolError("InvalidArgument", "Give a recipient public key or a passphrase, not both");
    const out = args.output_path ? outputFile(ctx.roots, args.output_path) : outputFile(ctx.roots, freeName(ctx.roots, f.path + ".scalar"));
    const name = args.store_file_name === false ? null : ctx.core.cleanFileName(path.basename(f.path)) ?? null;
    const media = args.media_type ?? null;
    const ident = args.tqh_identity ?? null;
    let pk = null;
    if (hasKey) {
      let text = args.recipient_public_key;
      if (!text) text = fs.readFileSync(inputFile(ctx.roots, args.recipient_public_key_file, 16384).path, "utf8");
      pk = coreCall(() => ctx.core.importPublicKey(text));
    }
    // Plan check before reading the file or asking for a passphrase, so a refusal costs the user nothing.
    const plan = checkEncrypt({ suite: pk ? pk.suite : "passphrase", bytes: f.size, env: ctx.env });
    const data = readFile(f);
    let r, mode, recipient = null, source = null;
    try {
      if (pk) {
        r = coreCall(() => ctx.core.encryptForRecipientWithSeal(pk.suite, data, pk.publicKey, name, media, ident));
        mode = pk.suite === "xwing" ? "v3-recipient-xwing" : "v3-recipient-mlkem1024";
        recipient = { suite: pk.suite, fingerprint: pk.keyFingerprint };
      } else {
        const p = await getPassphrase(args.passphrase, { roots: ctx.roots, purpose: `Encrypt "${path.basename(f.path)}" with a passphrase (at least 12 characters).`, confirm: true });
        source = p.source;
        r = coreCall(() => ctx.core.encryptPassphraseWithSeal(data, p.value, name, media, ident));
        mode = "v3-passphrase";
      }
    } finally {
      data.fill(0);
    }
    writeNewFile(out, r.file);
    const plan_after = plan.tier === "free" ? { tier: "free", encryptions_this_month: recordEncryption(ctx.env), free_monthly_limit: FREE_MONTHLY } : { tier: "paid" };
    return {
      plan: plan_after,
      output_path: out,
      output_bytes: r.file.length,
      format: mode,
      recipient,
      passphrase_from: source,
      stored_name: name,
      tqh12_seal: seal(r.tqh),
      note: recipient
        ? "Only the holder of the key file with this fingerprint can open it. The original file was not changed or deleted."
        : "Keep the passphrase: nobody, including Scalar Psi, can recover the file without it. The original file was not changed or deleted.",
    };
  },

  async decrypt_file(ctx, args) {
    const explicit = args.output_path ? outputFile(ctx.roots, args.output_path) : null;
    const { o, file, unlockedWith } = await openFile(ctx, args, "Decrypt");
    try {
      const out = explicit ?? outputFile(ctx.roots, freeName(ctx.roots, defaultDecryptName(ctx.core, file.path, o.name)));
      writeNewFile(out, o.data);
      return { output_path: out, permissions: process.platform === "win32" ? "default for the folder" : "owner only (0600)", unlocked_with: unlockedWith, ...openedSummary(o), contents_returned: false };
    } finally {
      o.data.fill(0);
    }
  },

  async verify_scalar_file(ctx, args) {
    const { o, file, unlockedWith } = await openFile(ctx, args, "Check");
    try {
      return { path: file.path, opens: true, unlocked_with: unlockedWith, ...openedSummary(o), contents_returned: false };
    } finally {
      o.data.fill(0);
    }
  },

  async create_recipient_key(ctx, args) {
    const suite = args.suite ?? "xwing";
    if (suite !== "xwing" && suite !== "mlkem1024") throw new ToolError("InvalidArgument", "suite must be \"xwing\" or \"mlkem1024\"");
    const explicit = args.key_file ? outputFile(ctx.roots, args.key_file) : null;
    const kp = coreCall(() => ctx.core.generateRecipientKey(suite));
    try {
      const fp7 = kp.keyFingerprint.replace(/\s+/g, "").slice(0, 7);
      const out = explicit ?? outputFile(ctx.roots, freeName(ctx.roots, path.join(ctx.roots[0], `scalar-key-${fp7}.scalar`)));
      const p = await getPassphrase(args.passphrase, { roots: ctx.roots, purpose: `Protect the new Scalar Ψ key file "${path.basename(out)}" with a passphrase (at least 12 characters).`, confirm: true });
      const sealed = coreCall(() => ctx.core.sealKeyFile(suite, kp.seed, p.value));
      writeNewFile(out, sealed);
      return {
        key_file: out,
        suite,
        public_key: kp.publicKeyText,
        fingerprint: kp.keyFingerprint,
        passphrase_from: p.source,
        note: "Share public_key freely. Keep the key file and its passphrase: if either is lost, files sent to this key can never be opened.",
      };
    } finally {
      kp.seed.fill(0);
    }
  },

  async show_public_key(ctx, args) {
    if (!!args.public_key === !!args.key_file) throw new ToolError("InvalidArgument", "Give either public_key or key_file");
    if (args.public_key) {
      const pk = coreCall(() => ctx.core.importPublicKey(args.public_key));
      return { suite: pk.suite, public_key: pk.publicKeyText, fingerprint: pk.keyFingerprint, valid: true };
    }
    const { kp, keyFile } = await openKey(ctx, args.key_file, args.passphrase);
    try {
      return { key_file: keyFile, suite: kp.suite, public_key: kp.publicKeyText, fingerprint: kp.keyFingerprint };
    } finally {
      kp.seed.fill(0);
    }
  },

  async scalar_format_info(ctx) {
    return {
      connector_version: ctx.version,
      core: ctx.info,
      wasm_sha256: ctx.wasmSha256,
      self_test: { ok: ctx.selfTest.ok, checks: ctx.selfTest.checks.map(c => `${c.ok ? "pass" : "FAIL"} ${c.name}`) },
      allowed_folders: ctx.roots,
      plan: planSummary(ctx.env),
      max_input_bytes: maxBytes(),
      format: {
        extension: ".scalar",
        media_type: "application/vnd.scalarpsi.scalar (proposed, not yet registered)",
        signature: "CE A8 31 32, then format tag 53 50 00 03",
        modes: ["1 passphrase: PBKDF2-HMAC-SHA256 666,000 rounds, AES-256-GCM", "2 recipient: X-Wing (ML-KEM-768 + X25519), HKDF-SHA256, AES-256-GCM", "3 recipient: ML-KEM-1024, HKDF-SHA384, AES-256-GCM"],
        older_files: "v1 to v2.1.3 open, read only",
        specification: "resource scalar://spec/v3",
      },
      status: "Tested build. Not yet independently audited. Patent pending, US App. No. 64/059,286.",
      privacy: "Runs entirely on this computer. No network access. Passphrases, keys and file contents never leave the machine through this connector.",
    };
  },
};

export async function callTool(ctx, name, args) {
  const h = handlers[name];
  if (!h || !ORDER.has(name)) throw new ToolError("UnknownTool", `Unknown tool: ${name}`);
  if (args !== undefined && (typeof args !== "object" || args === null || Array.isArray(args))) throw new ToolError("InvalidArgument", "arguments must be an object");
  const schema = TOOLS[ORDER.get(name)].inputSchema;
  const a = args ?? {};
  for (const k of Object.keys(a)) if (!(k in schema.properties)) throw new ToolError("InvalidArgument", `Unknown argument: ${k}`);
  for (const k of schema.required ?? []) if (a[k] === undefined) throw new ToolError("InvalidArgument", `Missing argument: ${k}`);
  for (const [k, v] of Object.entries(a)) {
    const t = schema.properties[k].type;
    if (t === "string" && typeof v !== "string") throw new ToolError("InvalidArgument", `${k} must be a string`);
    if (t === "boolean" && typeof v !== "boolean") throw new ToolError("InvalidArgument", `${k} must be true or false`);
  }
  return h(ctx, a);
}
