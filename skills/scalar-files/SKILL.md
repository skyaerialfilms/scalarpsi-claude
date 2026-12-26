---
name: scalar-files
description: Use when the user wants to encrypt, decrypt, send, share, check or inspect a .scalar (Scalar Ψ) file, make or share a Scalar Ψ public key, or protect a file in their project with post-quantum encryption.
---

# Working with .scalar files

The Scalar Ψ tools run on the user's own computer. Every encryption step runs in the Scalar Ψ v3 core
(Rust compiled to WebAssembly, hash-pinned and self-tested when the server starts). Nothing is uploaded.

## Rules

1. **Never ask the user to type a passphrase or key into the chat.** Leave `passphrase` out of the call: a
   password dialog opens on the user's screen. If the user says they keep the passphrase in a file, use
   `{"source": "file", "path": "<that file>"}`. If they saved one in the connector settings, use
   `{"source": "env"}`. If the user pastes a passphrase into the chat anyway, tell them it is now in the chat
   history and suggest they use a new one for future files.
2. **Do not read decrypted files unless the user asks.** `decrypt_file` writes a new file readable only by the
   user and returns its path and size, never the contents. Opening that file in the conversation sends its
   contents to the model, so do it only when the user wants Claude to work with the contents.
3. **Prefer recipient keys for sending files to someone.** Ask for the recipient's public key (text that
   starts with `spk1:` or `spk2:`), then call `encrypt_file` with `recipient_public_key`. That needs no
   secret at all. Read the recipient's 28-digit fingerprint back to the user so they can compare it with
   the recipient by phone or in person.
4. **Files are never overwritten or deleted.** The original stays after encrypting. If the user wants the
   original removed, tell them to delete it themselves once they have checked the .scalar file opens
   (`verify_scalar_file`).
5. Use `inspect_scalar_file` first when unsure what a file is. It needs no secret.

## Common tasks

- **Encrypt for a colleague:** `encrypt_file {input_path, recipient_public_key}`.
- **Encrypt with a passphrase:** `encrypt_file {input_path}`; the dialog asks twice. New passphrases need
  at least 12 characters.
- **Open a file someone sent:** `inspect_scalar_file` to see if it is a passphrase or recipient file, then
  `decrypt_file {input_path}` (passphrase) or `decrypt_file {input_path, key_file}` (recipient).
- **Get a key so others can send you files:** `create_recipient_key {}` (X-Wing, default) or
  `{suite: "mlkem1024"}` for the CNSA 2.0 algorithm set. Share `public_key`; the key file and its passphrase
  stay with the user. Losing either means files sent to that key can never be opened.
- **Older files** (Scalar Ψ v1 to v2.1.3) open read-only. If one is refused as `UnsupportedVersion`, retry
  with `try_as_older_file: true`.

## What to say, and not say

Say: "tested build". Do not say it is audited or certified. The protection comes from AES-256-GCM, the passphrase
key derivation (PBKDF2, 666,000 rounds) and, for recipient files, ML-KEM. The TQH-12 seal in every file is a
keyed integrity seal checked on decrypt; it adds no secrecy beyond AES-256-GCM. Do not call the product
"unbreakable", "quantum-proof", "military grade" or "certified": none of that is established. Mode 3 uses
only CNSA 2.0 algorithms but is not CNSA 2.0 compliant (that needs validated modules).

## Errors

- `AuthFailed`: wrong passphrase or key, or the file was changed. These cannot be told apart.
- `WrongRecipient`: the file was made for a different key; compare fingerprints.
- `ContextRequired`: the file belongs to a Sanctum server deployment and opens only there.
- `PromptCancelled` / `NoPrompt`: the dialog was closed, or this machine has no display; offer the file or
  settings source instead.
- `OutsideAllowedFolders`: the tools only use the folder the user chose in the connector's settings.
