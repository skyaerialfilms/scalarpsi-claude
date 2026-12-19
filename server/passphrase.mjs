// Where a passphrase comes from. The goal: the passphrase never passes through the conversation, so it
// never reaches the model, the chat transcript or Anthropic's servers.
//
//   prompt  (default) a password dialog on the user's own screen, which also means a person approves each
//           use. macOS: osascript; Windows: PowerShell; Linux: zenity or kdialog. SCALARPSI_ASKPASS can name
//           any program that takes the message as its argument and prints the passphrase (like SSH_ASKPASS).
//   file    the first line of a file inside the allowed folders. Claude passes the path, never the contents.
//   env     SCALARPSI_PASSPHRASE, set from the plugin's or extension's sensitive setting (stored in the OS
//           credential store by Claude Code / Claude Desktop).
//   inline  the passphrase typed into the conversation. Refused unless SCALARPSI_ALLOW_INLINE_PASSPHRASE=1,
//           because it then sits in the chat history and is sent to the model provider.
import { execFile } from "node:child_process";
import fs from "node:fs";
import { ToolError, inputFile } from "./paths.mjs";

const PROMPT_TIMEOUT_MS = 5 * 60 * 1000;
const MAX_PASSPHRASE_FILE = 8192;

export const SOURCES = ["prompt", "file", "env", "inline"];

function unset(v) {
  return v === undefined || v === null || v === "" || /^\$\{.*\}$/.test(v);
}

function stripNewline(s) {
  return s.replace(/\r?\n$/, "");
}

function run(cmd, args, env) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout: PROMPT_TIMEOUT_MS, env: { ...process.env, ...env }, windowsHide: true, maxBuffer: 64 * 1024 }, (err, stdout) => {
      if (err) reject(err);
      else resolve(stripNewline(String(stdout)));
    });
  });
}

const PS_SCRIPT = `
Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$f = New-Object System.Windows.Forms.Form
$f.Text = 'Scalar Ψ'; $f.Width = 460; $f.Height = 190; $f.StartPosition = 'CenterScreen'; $f.TopMost = $true
$f.FormBorderStyle = 'FixedDialog'; $f.MaximizeBox = $false; $f.MinimizeBox = $false
$l = New-Object System.Windows.Forms.Label; $l.Left = 12; $l.Top = 12; $l.Width = 420; $l.Height = 48; $l.Text = $env:SCALARPSI_PROMPT_MESSAGE
$t = New-Object System.Windows.Forms.TextBox; $t.Left = 12; $t.Top = 66; $t.Width = 420; $t.UseSystemPasswordChar = $true
$ok = New-Object System.Windows.Forms.Button; $ok.Text = 'OK'; $ok.Left = 256; $ok.Top = 104; $ok.DialogResult = 'OK'
$c = New-Object System.Windows.Forms.Button; $c.Text = 'Cancel'; $c.Left = 346; $c.Top = 104; $c.DialogResult = 'Cancel'
$f.Controls.AddRange(@($l, $t, $ok, $c)); $f.AcceptButton = $ok; $f.CancelButton = $c
if ($f.ShowDialog() -eq 'OK') { [Console]::Out.Write($t.Text); exit 0 } else { exit 1 }
`;

/** The command used to show a password dialog here, or null if there is none. */
export function promptCommand(env = process.env, platform = process.platform) {
  if (!unset(env.SCALARPSI_ASKPASS)) return { kind: "askpass", cmd: env.SCALARPSI_ASKPASS };
  if (platform === "darwin") return { kind: "osascript", cmd: "osascript" };
  if (platform === "win32") return { kind: "powershell", cmd: "powershell.exe" };
  if (env.DISPLAY || env.WAYLAND_DISPLAY) return { kind: "linux-dialog", cmd: "zenity" };
  return null;
}

async function showPrompt(message) {
  const p = promptCommand();
  if (!p) {
    throw new ToolError("NoPrompt", "No password dialog is available here (no display). Use a passphrase file or the configured passphrase setting instead");
  }
  try {
    switch (p.kind) {
      case "askpass":
        return await run(p.cmd, [message]);
      case "osascript":
        // The message is passed as an argument, never spliced into the script.
        return await run("osascript", [
          "-e", "on run argv",
          "-e", 'display dialog (item 1 of argv) default answer "" with hidden answer with title "Scalar Ψ" buttons {"Cancel", "OK"} default button "OK" cancel button "Cancel"',
          "-e", "return text returned of result",
          "-e", "end run",
          message,
        ]);
      case "powershell":
        return await run("powershell.exe", ["-NoProfile", "-NonInteractive", "-STA", "-Command", PS_SCRIPT], { SCALARPSI_PROMPT_MESSAGE: message });
      case "linux-dialog": {
        // zenity and kdialog read the text as markup: escape it so a file name shows as written.
        message = message.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
        try {
          return await run("zenity", ["--entry", "--hide-text", "--title=Scalar Ψ", `--text=${message}`]);
        } catch (e) {
          if (e.code !== "ENOENT") throw e;
          return await run("kdialog", ["--title", "Scalar Ψ", "--password", message]);
        }
      }
    }
  } catch (e) {
    if (e.code === "ENOENT") throw new ToolError("NoPrompt", "No password dialog program was found (zenity or kdialog on Linux). Use a passphrase file or the configured passphrase setting instead");
    if (e.killed) throw new ToolError("PromptTimedOut", "The passphrase dialog was not answered within 5 minutes");
    throw new ToolError("PromptCancelled", "The passphrase dialog was cancelled");
  }
}

/**
 * Get a passphrase. `spec` is the tool's `passphrase` argument (or undefined, meaning the default source).
 * `purpose` is shown in the dialog so the person knows what they are approving. With `confirm`, the dialog
 * asks twice (new files and new keys), so a typo cannot lock the person out of their own file.
 * Returns { value, source }. The value is never logged or returned to the client.
 */
export async function getPassphrase(spec, { roots, purpose, confirm = false, env = process.env }) {
  const s = spec ?? {};
  if (typeof s !== "object" || Array.isArray(s)) throw new ToolError("InvalidArgument", "passphrase must be an object such as {\"source\": \"prompt\"}");
  const source = s.source ?? "prompt";
  switch (source) {
    case "prompt": {
      const value = await showPrompt(`${purpose}\n\nEnter the passphrase:`);
      if (confirm) {
        const again = await showPrompt(`${purpose}\n\nType the passphrase again to confirm:`);
        if (again !== value) throw new ToolError("PassphraseMismatch", "The two passphrases did not match. Nothing was written");
      }
      if (!value) throw new ToolError("PromptCancelled", "No passphrase was entered");
      return { value, source };
    }
    case "file": {
      const f = inputFile(roots, s.path, MAX_PASSPHRASE_FILE);
      const text = fs.readFileSync(f.path, "utf8");
      const value = text.split(/\r?\n/, 1)[0];
      if (!value) throw new ToolError("InvalidArgument", "The passphrase file is empty");
      return { value, source };
    }
    case "env": {
      if (unset(env.SCALARPSI_PASSPHRASE)) throw new ToolError("NoConfiguredPassphrase", "No passphrase is configured. Set it in the connector's settings (stored in the OS credential store), or use the prompt or file source");
      return { value: env.SCALARPSI_PASSPHRASE, source };
    }
    case "inline": {
      if (env.SCALARPSI_ALLOW_INLINE_PASSPHRASE !== "1") {
        throw new ToolError(
          "InlinePassphraseRefused",
          "A passphrase typed into the conversation is refused: it would be stored in the chat and sent to the model. Use source \"prompt\" (a dialog on your screen), \"file\", or \"env\". To allow it anyway, start the server with SCALARPSI_ALLOW_INLINE_PASSPHRASE=1",
        );
      }
      if (typeof s.value !== "string" || !s.value) throw new ToolError("InvalidArgument", "passphrase.value is required for the inline source");
      return { value: s.value, source };
    }
    default:
      throw new ToolError("InvalidArgument", `passphrase.source must be one of ${SOURCES.join(", ")}`);
  }
}
