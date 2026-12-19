# Scalar Ψ for Claude

Encrypt, decrypt and inspect `.scalar` files from Claude, on your own computer.

This is a local MCP server, packaged as a Claude plugin (Claude Code, Cowork, claude.ai with a connected
computer) and as a desktop extension (`.mcpb`, Claude Desktop). It runs the same Scalar Ψ v3 core as the
Scalar Foundry website: the Rust core compiled to WebAssembly, checked against a pinned SHA-256 and put
through its known-answer self-tests every time the server starts. If either check fails, the server does not
start. There is no JavaScript fallback for any cryptography.

**Status: tested build. Not yet independently audited.** Patent pending, US App. No. 64/059,286.

## What Claude can do with it

| Tool | What it does | Writes files |
| --- | --- | --- |
| `inspect_scalar_file` | Says what a file is from its public header: version, mode, rounds, recipient fingerprint, Sanctum binding. No secret needed. | No |
| `encrypt_file` | Encrypts a file to a new `.scalar` v3 file, for a recipient's public key (no secret needed) or with a passphrase. | New file only |
| `decrypt_file` | Decrypts a `.scalar` file (v3, or v1 to v2.1.3) into a new file readable only by you. Never returns the contents. | New file only |
| `verify_scalar_file` | Checks a file opens and its TQH-12 seal matches, without writing anything. | No |
| `create_recipient_key` | Makes a post-quantum key pair (X-Wing, or ML-KEM-1024) and saves the private part in a passphrase-protected key file. | New file only |
| `show_public_key` | Checks a public key, or shows the one for your key file, with its 28-digit fingerprint. | No |
| `scalar_format_info` | Shows the format parameters, the core's pinned hash and self-test results, and the folders in use. | No |

The full format specification is available to Claude as the resource `scalar://spec/v3`.

## Plans

| | Free | Any active Scalar Ψ licence |
| --- | --- | --- |
| Open, check, inspect files | Unlimited | Unlimited |
| Encrypt (passphrase, X-Wing) | 100 files a month (resets the 1st, UTC), up to 250 MB | Unlimited, up to 2 GiB |
| Encrypt to ML-KEM-1024 (CNSA 2.0 set) | No | Yes |

Paste the licence you received after buying a plan (https://scalarpsi.com/pricing/) into the connector's
**Scalar Ψ licence** setting, or point `SCALARPSI_LICENCE_FILE` at it. It is checked offline (ML-DSA-65 and
Ed25519 signatures, against the production public key). The free count is a local file holding the month and a
number; it is never sent anywhere.

## How secrets are kept out of the chat

The model never needs to see a passphrase or a private key:

- **Recipient files need no secret to make.** Encrypting for someone's public key (`spk1:…` or `spk2:…`)
  uses only public information.
- **Passphrases are typed into a dialog on your screen** (macOS, Windows, and Linux with zenity or
  kdialog), not into the chat. The dialog names the file, so each use is approved by you. New passphrases
  are asked for twice.
- Or keep the passphrase in a **file** (Claude passes the path, never the contents), or **save it in the
  connector's settings**, where Claude Code or Claude Desktop keeps it in the system credential store.
- A passphrase typed into the chat is **refused** unless you start the server with
  `SCALARPSI_ALLOW_INLINE_PASSPHRASE=1`, because it would be stored in the conversation.
- **Decrypted contents are not returned to Claude.** They go to a new file with owner-only permissions
  (0600 on macOS and Linux). Claude reads that file only if you ask it to.

## File rules

- Reads and writes only inside the folder you choose (Claude Code: the plugin setting, or the current
  project; Claude Desktop: the folders you pick when installing). Symbolic links that lead outside are
  refused.
- Never overwrites or deletes a file. Encrypting leaves the original in place.
- Inputs above 512 MiB are refused (set `SCALARPSI_MAX_BYTES` to change it, up to the format's 2 GiB).
- Files bound to a Sanctum tenant open only through that tenant's Sanctum agent.

## Install

Needs Node.js 20 or later (Claude Desktop includes it).

**Claude Code**

```
/plugin marketplace add skyaerialfilms/scalarpsi-claude
/plugin install scalarpsi@scalarpsi
```

or, from a checkout: `claude --plugin-dir .` (in this repository) or `claude --plugin-dir ./connector` (in the main Scalar Ψ repository).

**Claude Desktop:** build the bundle with `npx @anthropic-ai/mcpb pack connector` and double-click the
`.mcpb` file, or drag it into Claude Desktop.

**Any MCP client:** run `node connector/server/index.mjs <folder>` as a stdio server.

Settings (environment variables): `SCALARPSI_ROOTS` (allowed folders, separated by `:` or `;` on Windows),
`SCALARPSI_PASSPHRASE` (saved passphrase), `SCALARPSI_LICENCE` or `SCALARPSI_LICENCE_FILE` (licence),
`SCALARPSI_STATE_DIR` (where the monthly count is kept), `SCALARPSI_ASKPASS` (your own password dialog program, like
`SSH_ASKPASS`), `SCALARPSI_MAX_BYTES`, `SCALARPSI_ALLOW_INLINE_PASSPHRASE`.

## Tests

In this repository: `node test/smoke.mjs` (starts the server, checks the core self-test, round-trips a file).

The full suite lives in the main Scalar Ψ repository (`node connector/test/run-all.mjs`): protocol (MCP
2025-11-25 handshake and 2026-07-28 stateless requests), every tool, all golden vectors, round trips in every
mode, refusals (wrong passphrase, tampering, short passphrases, folders, symbolic links, inline passphrases),
the dialog paths, a 64 MiB file, interoperability with the native CLI, a check that no passphrase ever crosses
the protocol stream, and a check that a server with an altered core refuses to start.

## Privacy Policy

Scalar Ψ for Claude runs entirely on your computer.

- **Data collection:** none. The server collects no personal data, usage data, analytics or telemetry. To
  apply the free plan's monthly limit it keeps a local file with the month and the number of files encrypted;
  that file never leaves your computer.
- **Use and storage:** it reads the files you ask Claude to process and writes the new files you ask for,
  inside the folders you allowed. A passphrase you save in the settings is stored by Claude Code or Claude
  Desktop in your system's credential store; the server itself stores nothing.
- **Third-party sharing:** none. The server makes no network connections at all.
- **Retention:** the server keeps nothing after a request. Files it writes stay on your disk until you
  delete them.
- **What Claude sees:** tool results (paths, sizes, formats, fingerprints, public keys) are part of your
  conversation with Claude and are handled under Anthropic's privacy policy. Passphrases, private keys and
  decrypted contents are not in tool results.
- **Contact:** legal@scalarpsi.com. Security reports: security@scalarpsi.com.

The full policy is in [PRIVACY.md](PRIVACY.md) and at https://scalarpsi.com/privacy/.

## Licence

See [LICENSE.md](LICENSE.md). The `.scalar` format specification is published under CC BY-ND 4.0.
