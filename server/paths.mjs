// File access rules for the connector.
//
// - Every path a tool receives must resolve (after following symbolic links) inside one of the allowed
//   folders. The folders come from the command line, SCALARPSI_ROOTS, CLAUDE_PROJECT_DIR, or the working
//   directory, in that order.
// - Output files are never overwritten: a new file is written next to the target with owner-only
//   permissions (0600 on Unix), synced, then hard-linked into place, which fails if the target exists.
// - Input files larger than SCALARPSI_MAX_BYTES (default 512 MiB) are refused before they are read.
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";

export class ToolError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const DEFAULT_MAX_BYTES = 512 * 1024 * 1024;
const HARD_MAX_BYTES = 2 * 1024 * 1024 * 1024; // the format's own limit (2 GiB of ciphertext)

export function maxBytes(env = process.env) {
  const n = Number(env.SCALARPSI_MAX_BYTES);
  if (Number.isFinite(n) && n > 0) return Math.min(Math.floor(n), HARD_MAX_BYTES);
  return DEFAULT_MAX_BYTES;
}

function unset(v) {
  // An optional plugin setting the user left empty can arrive empty or as its unsubstituted placeholder.
  return v === undefined || v === null || v === "" || /^\$\{.*\}$/.test(v);
}

export function resolveRoots(argv = [], env = process.env, cwd = process.cwd()) {
  let raw = argv.filter(a => !unset(a));
  if (!raw.length && !unset(env.SCALARPSI_ROOTS)) raw = env.SCALARPSI_ROOTS.split(path.delimiter).filter(Boolean);
  if (!raw.length && !unset(env.CLAUDE_PROJECT_DIR)) raw = [env.CLAUDE_PROJECT_DIR];
  if (!raw.length) raw = [cwd];
  const roots = [];
  for (const r of raw) {
    try {
      const real = fs.realpathSync(path.resolve(cwd, r));
      if (fs.statSync(real).isDirectory() && !roots.includes(real)) roots.push(real);
    } catch {
      // A folder that does not exist is skipped; the server reports the folders it actually uses.
    }
  }
  if (!roots.length) throw new Error("No usable folder: give at least one existing folder the connector may use");
  return roots;
}

function inside(root, p) {
  const rel = path.relative(root, p);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function within(roots, real) {
  return roots.some(r => inside(r, real));
}

function base(roots, p) {
  if (typeof p !== "string" || !p.trim()) throw new ToolError("InvalidPath", "A path is required");
  if (p.includes("\0")) throw new ToolError("InvalidPath", "Path contains a NUL byte");
  return path.resolve(roots[0], p);
}

/** An existing regular file inside the allowed folders. Returns its real path and size. */
export function inputFile(roots, p, limit = maxBytes()) {
  const abs = base(roots, p);
  let real;
  try {
    real = fs.realpathSync(abs);
  } catch {
    throw new ToolError("NotFound", `No such file: ${abs}`);
  }
  if (!within(roots, real)) throw new ToolError("OutsideAllowedFolders", `${abs} is outside the folders this connector may use (${roots.join(", ")})`);
  const st = fs.statSync(real);
  if (!st.isFile()) throw new ToolError("NotAFile", `${abs} is not a regular file`);
  if (st.size > limit) throw new ToolError("TooLarge", `${abs} is ${st.size} bytes; the limit is ${limit} bytes (SCALARPSI_MAX_BYTES)`);
  return { path: real, size: st.size };
}

/** A path for a new file inside the allowed folders. Its folder must exist; the file must not. */
export function outputFile(roots, p) {
  const abs = base(roots, p);
  const name = path.basename(abs);
  if (!name || name === "." || name === "..") throw new ToolError("InvalidPath", `${abs} is not a file path`);
  let dir;
  try {
    dir = fs.realpathSync(path.dirname(abs));
  } catch {
    throw new ToolError("NotFound", `Folder does not exist: ${path.dirname(abs)}`);
  }
  if (!fs.statSync(dir).isDirectory()) throw new ToolError("NotFound", `Not a folder: ${path.dirname(abs)}`);
  if (!within(roots, dir)) throw new ToolError("OutsideAllowedFolders", `${abs} is outside the folders this connector may use (${roots.join(", ")})`);
  const out = path.join(dir, name);
  if (fs.existsSync(out) || isLink(out)) throw new ToolError("AlreadyExists", `${out} already exists. This connector never overwrites files: choose another output path`);
  return out;
}

function isLink(p) {
  try {
    return fs.lstatSync(p).isSymbolicLink();
  } catch {
    return false;
  }
}

/** First free name of the form "stem (2).ext", "stem (3).ext" ... in the same folder, for default outputs. */
export function freeName(roots, p) {
  const abs = base(roots, p);
  if (!fs.existsSync(abs) && !isLink(abs)) return abs;
  const ext = path.extname(abs);
  const stem = abs.slice(0, abs.length - ext.length);
  for (let i = 2; i < 1000; i++) {
    const c = `${stem} (${i})${ext}`;
    if (!fs.existsSync(c) && !isLink(c)) return c;
  }
  throw new ToolError("AlreadyExists", `Could not find a free file name near ${abs}`);
}

export function readFile(f) {
  return new Uint8Array(fs.readFileSync(f.path));
}

/**
 * Write bytes to a new file with owner-only permissions, without ever replacing an existing file.
 * Writes a temporary file (mode 0600, exclusive create), syncs it, then hard-links it to the target, which
 * fails atomically if the target appeared in the meantime. File systems without hard links fall back to an
 * exclusive create of the target itself.
 */
export function writeNewFile(out, data) {
  const dir = path.dirname(out);
  const tmp = path.join(dir, `.${path.basename(out)}.${process.pid}-${randomBytes(6).toString("hex")}.tmp`);
  const write = (p) => {
    const fd = fs.openSync(p, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    try {
      fs.writeSync(fd, data);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  };
  write(tmp);
  try {
    fs.linkSync(tmp, out);
  } catch (e) {
    if (e.code === "EEXIST") {
      fs.rmSync(tmp, { force: true });
      throw new ToolError("AlreadyExists", `${out} already exists. This connector never overwrites files`);
    }
    // No hard links here (some network and FAT file systems): create the target exclusively instead.
    fs.rmSync(tmp, { force: true });
    try {
      write(out);
    } catch (e2) {
      if (e2.code === "EEXIST") throw new ToolError("AlreadyExists", `${out} already exists. This connector never overwrites files`);
      fs.rmSync(out, { force: true }); // created by us above and only partly written
      throw e2;
    }
    return;
  }
  fs.rmSync(tmp, { force: true });
}
