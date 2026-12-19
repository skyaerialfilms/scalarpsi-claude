# Privacy Policy: Scalar Ψ for Claude

Last updated: 16 December 2026. Applies to the Scalar Ψ plugin and desktop extension for Claude (the
"connector"), version 0.1 and later. Publisher: Scalar Psi Project, legal@scalarpsi.com.

## Summary

The connector runs only on your own computer and makes no network connections. It collects nothing and
sends nothing to us or to anyone else.

## Data collection

The connector collects no personal data, no usage data, no analytics and no crash reports.

## How data is used and stored

- **Files.** When you ask Claude to encrypt, decrypt, check or inspect a file, the connector reads that file
  from a folder you allowed, processes it in memory on your computer, and writes any new file to a folder
  you allowed. It never overwrites or deletes files.
- **Passphrases.** By default you type passphrases into a dialog on your own screen; the connector uses them
  in memory for that one operation and does not store them. If you choose to save a passphrase in the
  connector's settings, Claude Code or Claude Desktop stores it in your operating system's credential store
  (for example the macOS Keychain or Windows Credential Manager); the connector reads it from there when it
  starts.
- **Keys.** Private keys exist only inside key files on your disk, protected by a passphrase. Public keys and
  fingerprints are shown to Claude because they are meant to be shared.
- **Free-plan count.** The connector keeps a small file on your computer with the current month and the number
  of files encrypted that month, to apply the free plan's limit. It holds nothing else and is never sent anywhere.
- **Licence.** If you add a licence key, it is checked offline and stored like a saved passphrase.
- **Decrypted contents** are written to a new file readable only by you and are not returned to Claude.

## Third-party sharing

None. The connector has no network code and contacts no server, including ours.

What the connector returns to Claude (file paths, sizes, formats, stored file names, fingerprints, public
keys, error messages) becomes part of your conversation and is handled by Anthropic under its own privacy
policy. If you ask Claude to read a decrypted file, its contents enter the conversation the same way.

## Data retention

The connector keeps no data between requests. Files it writes remain on your computer until you delete
them. A saved passphrase remains in your credential store until you clear the setting or uninstall the
connector.

## Children

The connector is not directed at children under 13 and collects no data from anyone.

## Changes

Changes to this policy are published at https://scalarpsi.com/privacy/ and in this file, with a new date.

## Contact

Privacy questions: legal@scalarpsi.com. Security reports: security@scalarpsi.com.
