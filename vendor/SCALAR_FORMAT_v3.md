# Scalar Ψ file format — version 3 (normative)

Status: **source implemented → tested build** (see `PROGRESS.md`). Not deployed. Not independently audited.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.
The Rust crate in `core/` and the golden vectors in `vectors/` are the source of truth.
If this text and the vectors disagree, the vectors win and this text is a bug.

## 1. Goals and non-goals

- One file format with a real version field and all parameters authenticated.
- Passphrase files: PBKDF2-HMAC-SHA256 at 666,000 iterations, AES-256-GCM.
- Recipient files: X-Wing hybrid KEM (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-06), AES-256-GCM.
- CNSA 2.0 recipient files: ML-KEM-1024 (FIPS 203), HKDF-SHA-384, AES-256-GCM: only algorithms on NSA's CNSA 2.0 list.
- Every v3 file carries a TQH-12 seal inside the encrypted payload.
- Every format shipped before v3 MUST remain decryptable (section 8).
- Non-goal: hiding that a file is a Scalar Ψ file. The magic bytes are public.

What protects the data: AES-256-GCM, the KDF and, for recipient files, ML-KEM (alone or in X-Wing).
The TQH-12 seal (section 6) is an identity-bound keyed seal and a required part of the format. It is checked on
decrypt. Its unforgeability comes from the key and HMAC; it adds no confidentiality and no strength beyond AES-GCM.

## 2. Byte order and notation

All integers are unsigned big-endian unless stated. `||` is concatenation. `HKDF` is HKDF-SHA256 (RFC 5869).

## 3. File layout

```
file = header_fixed (64) || header_ext (ext_len) || ciphertext (ct_len) || padding
```

### 3.1 Fixed header (64 bytes)

| Offset | Len | Field | Rule |
|---|---|---|---|
| 0 | 4 | magic | `CE A8 31 32` ("Ψ12" in UTF-8) |
| 4 | 4 | format tag | `53 50 00 03` ("SP", then u16 version = 3) |
| 8 | 1 | mode | `0x01` passphrase, `0x02` recipient (X-Wing), `0x03` recipient (ML-KEM-1024, CNSA 2.0 set). Other values: reject |
| 9 | 1 | aead | `0x01` AES-256-GCM. Other values: reject |
| 10 | 1 | kdf | mode 1: `0x01` PBKDF2-HMAC-SHA256 or `0x04` PBKDF2-HMAC-SHA384 (CNSA 2.0 profile, section 12). mode 2: `0x02` HKDF-SHA256. mode 3: `0x03` HKDF-SHA384. Other: reject |
| 11 | 1 | flags | bit 0 (`0x01`) = bound to a tenant context (section 4.1). bit 1 (`0x02`) = module-generated IV (section 3.4). Any other bit: reject |
| 12 | 4 | kdf_iterations | mode 1: 600,000 ≤ n ≤ 2,000,000 (about 3× the default, so a crafted file cannot make a reader work much longer than a real one; red-team RT-C3); writers MUST write 666,000. modes 2, 3: MUST be 0 |
| 16 | 16 | salt | random, from a CSPRNG |
| 32 | 12 | nonce | random, from a CSPRNG. With flags bit 1 it is generated inside the cryptographic module during encryption and written here afterwards |
| 44 | 4 | ext_len | mode 1: MUST be 0. mode 2: MUST be 1152. mode 3: MUST be 1600 |
| 48 | 8 | ct_len | 17 ≤ ct_len ≤ 2,147,483,648 (2 GiB). Includes the 16-byte GCM tag |
| 56 | 8 | context tag / reserved | flags `0x01`: the 8-byte context tag (section 4.1). Flags `0x00`: MUST be all zero |

### 3.2 Header extension

Mode 1: empty.

Mode 2 (1152 bytes):

| Offset (in ext) | Len | Field |
|---|---|---|
| 0 | 1120 | X-Wing ciphertext |
| 1120 | 32 | recipient key id = SHA-256(X-Wing encapsulation key, 1216 bytes) |

Mode 3 (1600 bytes):

| Offset (in ext) | Len | Field |
|---|---|---|
| 0 | 1568 | ML-KEM-1024 ciphertext |
| 1568 | 32 | recipient key id = first 32 bytes of SHA-384(ML-KEM-1024 encapsulation key, 1568 bytes) |

### 3.3 Padding

After the ciphertext, writers MUST append zero bytes (`00`) so the total file length is a multiple of 432, using
the fewest bytes that achieve this (0 to 431).
Readers MUST require `file_len >= 64 + ext_len + ct_len`, `file_len - (64 + ext_len + ct_len) < 432`, `file_len mod 432 = 0`
and every padding byte equal to zero, and MUST reject the file with `InvalidHeader("padding")` otherwise, before any key derivation.

The padding is outside the AEAD, but its length follows from the authenticated `ct_len` and its content is fixed, so every
byte of a valid v3 file is either authenticated or checked: no byte can be changed without the file being refused
(red-team RT-C1). Padding gives coarse length hiding only. (Before 2026-12-15 the padding was random and ignored by readers;
no files of that kind were distributed.)

### 3.4 Associated data

`AAD = header_fixed || header_ext` exactly as stored. Every header byte, including `ct_len`, is authenticated.

**Module-generated IV (flags bit 1).** FIPS 140-3 (IG C.H) only approves AES-GCM encryption when the validated module
generates the IV itself. A writer backed by a validated module therefore sets flags bit 1 and computes the AAD with
the 12 nonce bytes (offsets 32–43) set to zero; the module draws the IV, encrypts, and the writer stores that IV at
offset 32. Writers whose IV does not come from a validated module MUST leave bit 1 clear. The bit only selects the
AAD rule: readers MUST NOT treat it as evidence of where the IV came from, since any writer can set it (red-team RT-F1). Readers seeing bit 1 MUST build the AAD the same way (nonce bytes zeroed) and decrypt with the stored IV.
The IV is still bound to the ciphertext by GCM itself (a changed IV changes the key stream and the tag check fails), and
the flag bit is inside the AAD, so it cannot be removed or added without `AuthFailed`. Readers that do not know bit 1
reject the file (section 3.1), so no file is ever read under the wrong AAD rule.

## 4. Key schedule

`H` is SHA-256 for kdf `0x01` and `0x02`, SHA-384 for kdf `0x03` and `0x04` (it follows the kdf byte).

```
mode 1:  master = PBKDF2-HMAC-H(P, salt, kdf_iterations, len(H))   (32 or 48 bytes)
         where P = UTF-8 of NFC(passphrase)
mode 2:  ss     = X-Wing.Decapsulate(seed, kem_ct)             (32 bytes)
         master = HKDF-Extract-SHA256(salt, ss)
mode 3:  ss     = ML-KEM-1024.Decaps(dk(seed), kem_ct)          (32 bytes)
         master = HKDF-Extract-SHA384(salt, ss)                 (48 bytes)

k_aead = HKDF-Expand-H(master, "ScalarPsi v3 aead key", 32)
k_tqh  = HKDF-Expand-H(master, "ScalarPsi v3 tqh key", 32)
ciphertext = AES-256-GCM-Encrypt(k_aead, nonce, inner_plaintext, AAD)
```

In mode 1, `master` is used directly as the HKDF pseudorandom key (it is already len(H) uniform bytes).
With flags bit 1, the AES-256-GCM IV is generated by the module (section 3.4) instead of being drawn by the writer.

### 4.1 Tenant context (Sanctum "frequency")
A writer MAY bind a file to a tenant context: a label of 1–64 bytes after NFC normalisation, no control characters.
Let H be the file's hash (section 4: it follows the kdf byte) and
`D = H("ScalarPsi v3 tenant context" || NFC(label))`. The writer sets flags bit 0 and stores `D[0..8]` at bytes 56–63.
Both subkey derivations append the digest to their info string:
`HKDF-Expand(master, "ScalarPsi v3 aead key" || "|context|" || D)` and likewise for the TQH key.
Without a context the derivation is unchanged.

Readers MUST check the context before any key derivation: flag set and no context supplied → `ContextRequired`;
tag mismatch, or a context supplied for an unbound file → `WrongContext`. The header is the AAD, so the flag and tag
are authenticated, and because the keys depend on D, a reader that skipped the check would still fail with `AuthFailed`.
The label is **not a secret** and adds no strength: it is domain separation, so a tenant's files cannot be opened by the
public site, by Foundry or by another tenant's deployment, even by someone holding the right passphrase or key.

## 5. Inner plaintext

```
inner_plaintext = meta_len (u16) || meta (meta_len bytes) || file_bytes
```

`meta_len` ≤ 1024. `meta` is a sequence of TLV records `tag (u8) || len (u16) || value`.
Tags MUST appear at most once, in increasing order. Unknown tags: reject.

| Tag | Name | Value rule |
|---|---|---|
| 0x01 | file name | UTF-8, 1–255 bytes, rules in 5.1 |
| 0x02 | media type | ASCII printable, 1–127 bytes |
| 0x03 | TQH-12 record | exactly 40 bytes, section 6. REQUIRED |
| 0x04 | TQH-12 identity | UTF-8, 1–64 bytes, no control, hidden or bidi characters (5.1). REQUIRED. Writers use "Ψ12" when the user gives none |

### 5.1 Name and identity rules (red-team RT-C4, RT-C5)

Writers MUST check these rules on encrypt, and readers MUST check them again on decrypt and reject the file with
`InvalidMeta` if they fail, so a file name or identity shown to a person, or used to save a file, is never misleading.

Hidden or bidi characters: U+00AD, U+034F, U+061C, U+115F, U+1160, U+17B4, U+17B5, U+180B–U+180F, U+200B–U+200F,
U+2028–U+202E, U+2060–U+206F, U+3164, U+FEFF, U+FFA0, U+FFF9–U+FFFB, U+1D173–U+1D17A, U+E0000–U+E007F.
Control characters are those of Unicode general category Cc.

A file name MUST:
- be 1–255 bytes of UTF-8, and not `.` or `..`;
- contain none of `/ \ : * ? " < > |`, no control characters and no hidden or bidi characters;
- not start or end with white space, and not end with `.`;
- not be a Windows device name, with or without an extension, in any letter case: `CON`, `PRN`, `AUX`, `NUL`,
  `CONIN$`, `CONOUT$`, `COM0`–`COM9`, `LPT0`–`LPT9`, and `COM`/`LPT` followed by `¹`, `²` or `³`.

Apps that store a name taken from the local file system SHOULD first clean it the way `meta::sanitize_name` does
(drop control, hidden and bidi characters; replace the other forbidden characters with `_`; trim; shorten to 255 bytes
keeping an extension of up to 16 bytes; prefix device names with `_`) and store no name if nothing usable is left.

A TQH-12 identity MUST be 1–64 bytes of UTF-8 with no control characters and no hidden or bidi characters.

## 6. TQH-12 seal

Inputs: `k_tqh` (32 bytes), identity `I` (UTF-8), `file_bytes`, hash `H` (section 4).
After step 1 every operation is integer arithmetic; `>>` on negative numbers is an arithmetic
(floor) shift and `/` truncates toward zero. Tables (canonical data, `core/src/tqh12_tables.rs`):
`SIN[i] = round(sin(2πi/1728)·2^30)`, `EXP[i] = round(exp(−i/144)·2^30)`, i = 0..1727 (12³ entries).

1. Parameters: `o = HKDF-Expand-H(HKDF-Extract-H(zero salt, k_tqh), I || "TQH12/params", 6)`;
   `k = 1 + (u16(o[0..2]) mod 1727)`, `φ = u16(o[2..4]) mod 1728`, `z = o[4] mod 144`, `b = 1 + (o[5] mod 143)`.
2. `d = H(file_bytes)`. Lattice of N = 144 (12²) points. For n in 0..143:
   `u = min(1727, (b·(n−z)²) / 12)`, `ψ[n] = ((SIN[(n·k + φ) mod 1728] · EXP[u]) >> 30) + ((d[n mod len(d)] − 128) << 18)`.
3. L² normalisation: `E = Σψ[n]²`, `R = isqrt(E)` (floor, at least 1), `ψ̂[n] = (ψ[n] << 30) / R`. Then Σψ̂² ≈ 2^60.
4. Winding number: points `P_i = (ψ̂[2i], ψ̂[2i+1])`, i = 0..71, closed polygon (P_71 → P_0).
   Quadrant q: 0 if x>0∧y≥0; 1 if x≤0∧y>0; 2 if x<0∧y≤0; 3 if x≥0∧y<0; origin → 0.
   For each edge, δ = (q(next) − q(this)) mod 4 → 0: 0, 1: +1, 3: −1, 2: +2 if cross(this,next) > 0, −2 if < 0, else 0.
   `W = (Σδ) div 4` (floor division). This is the exact winding number around the origin.
5. Spectral entropy: integer DFT, `re_j = (Σ ψ̂[n]·SIN[(12jn + 432) mod 1728]) >> 30`, `im_j = (−Σ ψ̂[n]·SIN[12jn mod 1728]) >> 30`,
   `P_j = re_j² + im_j²`, `p_j = (P_j << 32) / ΣP` (Q32). `L(x)` = log₂ x in Q24 by the bit-by-bit squaring method
   (`core/src/tqh.rs::log2_q24`). `Hq = ((Σ_{p_j>0} p_j · (32·2^24 − L(p_j))) / L(144)) >> 8`, capped at 2^24.
6. `fp = H("TQH12" || i32(W) || u32(Hq) || u8(len I) || I || d)`; `tag = first 32 bytes of HMAC-H(k_tqh, "TQH12" || fp)`.

Record = `i32(W) || u32(Hq) || tag` (40 bytes). The reader recomputes it and MUST reject the file on any
difference (constant-time compare) with `TqhMismatch`. Display only: the "Ψ12 address" is `u64(fp[0..8]) mod 12^12`
written as 12 Aether numerals (section 11.1). Known answers: `vectors/tqh12.json`.

## 7. Passphrase policy (enforced in the library, mode 1 encrypt)

- NFC-normalise, then require 12 ≤ characters (Unicode scalar values) and UTF-8 length ≤ 1024 bytes. The FIPS and
  CNSA 2.0 profiles (section 12) require 14 characters, because the validated module refuses PBKDF2 passwords under 14 bytes.
- Decrypt applies no minimum (old files must open), only the 1024-byte maximum.
- Input longer than 4096 bytes is refused before normalisation (NFC shrinks UTF-8 by at most a factor of 3, so such input
  can never pass the 1024-byte check); this keeps an oversized paste from costing time (red-team RT-C6).

## 8. Legacy formats (decrypt only; writers MUST NOT produce them)

All legacy files: `magic(4) || salt(16) || iv(12) || noise(28) || ct_len(u32 at 60) || ciphertext || padding to 432`.
There is no version field; the noise region is random. The "sentinel C3A83200 / version byte" described in
the v2.1 spec was never written by any shipped build.

| Name | Key | AAD |
|---|---|---|
| L-PASS-NOAAD (v1, v2.0, v2.1.0) | PBKDF2-HMAC-SHA256(raw UTF-8 passphrase, salt, 144,000) | none |
| L-PASS-AAD (v2.1.1–v2.1.3) | same | bytes 0–63 with bytes 60–63 set to zero |
| L-WALLET-NOAAD / L-WALLET-AAD | HKDF(ikm = signature bytes, salt, info "Scalar-Psi-AES-Key") | as above |

Legacy readers MUST check `16 ≤ ct_len` and `64 + ct_len ≤ file_len`, derive the key once, try AAD first,
then no AAD. Legacy files have no authenticated header, so their noise and padding can be altered without detection.

## 9. Format detection

1. `file_len < 64` or magic mismatch → `NotScalar`.
2. Bytes 4–7 equal `53 50 00 03` → parse as v3. Every error from here on (header rules, padding, AEAD) is final.
3. Bytes 4–5 equal `53 50` and version ≠ 3 → `UnsupportedVersion` (reserved for future versions).
4. Otherwise → legacy.

A general reader MUST NOT retry a file as legacy after step 2 or 3 fails (red-team RT-C2): an automatic retry would let a
damaged or future-version file be read under the weaker legacy rules. A legacy file's random salt starts with `53 50`
with probability 2⁻¹⁶ (about 1 in 65,536), so such an old file is reported as v3 or `UnsupportedVersion`. Readers SHOULD
offer an explicit action ("Try as an older file" in the Foundry, `decrypt-legacy` in the CLI) that runs the section 8
decrypt only when a person asks for it.

## 10. Errors

Readers return one of: `NotScalar`, `Truncated`, `UnsupportedVersion`, `InvalidHeader(field)`, `KdfOutOfBounds`,
`TooLarge`, `ContextRequired`, `WrongContext`, `WrongRecipient` (key id mismatch), `AuthFailed` (wrong passphrase or modified file; these cannot be
told apart), `InvalidMeta`, `TqhMismatch`, `PassphrasePolicy`. No plaintext is returned on any error.

## 11. Recipient keys

| Suite | Secret (seed) | Public key | Key file media type |
|---|---|---|---|
| X-Wing (mode 2) | 32 bytes | 1216 bytes | `application/vnd.scalarpsi.key` |
| ML-KEM-1024 (mode 3) | 64 bytes (d‖z, FIPS 203) | 1568 bytes | `application/vnd.scalarpsi.key.mlkem1024` |

- The seed is stored only inside a mode-1 file of the media type above (the "key file"), so it is protected by the passphrase rules.
- Key-file media types are plain vendor-tree names under RFC 6838 (no "+" suffix, which is reserved for registered
  structured syntaxes). Until 2026-12-15 the ML-KEM-1024 key file used `application/vnd.scalarpsi.key+mlkem1024`;
  no such files were distributed, so readers do not accept the old label.
- Displayed key id: the fingerprint of section 11.1 (Aether numerals of the header key id).
- KEM randomness (seeds, X-Wing 64-byte / ML-KEM 32-byte encapsulation randomness) MUST come from a CSPRNG
  (`crypto.getRandomValues` in browsers, the OS RNG natively). It is never reused.
- A recipient key is independent of any wallet key.
- Mode 3 uses only CNSA 2.0 algorithms. Using them does not by itself meet CNSA 2.0, which also requires
  validated implementations (NIAP / CMVP); this code does not have them.

### 11.1 Public key text and fingerprints

- Text form, for pasting into chat or email: `spk1:` (X-Wing) or `spk2:` (ML-KEM-1024), then the public key in
  unpadded base64url (RFC 4648 section 5). Readers ignore white space anywhere (mail clients wrap lines), refuse input over
  8192 bytes, and accept a key only with the exact length for its suite that passes the FIPS 203 encapsulation-key check.
- Fingerprint shown to people: the first 12 bytes of the key id (section 3.2) in Aether numerals, each
  3-byte group written as 7 digits, 28 digits in all, shown in four groups of seven. Foundry and Sanctum use the same
  derivation, so two people can compare a key by reading it aloud.
- Aether numerals: the symbols `0123456789XE`, where each symbol's value is its position in that string. A number is
  written most significant symbol first, zero-filled to the stated width, by repeated division by the number of symbols.
  Reference: `core/src/dodeca.rs`.

## 12. Algorithm profiles

A writer encrypts under one of three profiles. The profile is not stored as a field: it follows from the mode, kdf and
flags bytes, and every reader that implements this specification opens files of all three (subject to section 12.1).

| Profile | Passphrase files (mode 1) | Recipient files | AES-GCM IV | Passphrase minimum |
|---|---|---|---|---|
| Standard | kdf `0x01` PBKDF2-HMAC-SHA256 | mode 2 (X-Wing) or mode 3 | writer's CSPRNG, flags bit 1 clear | 12 characters |
| FIPS | kdf `0x01` PBKDF2-HMAC-SHA256 | mode 3 only | module-generated with bit 1 set in a validated-module build; writer's CSPRNG with bit 1 clear otherwise | 14 characters |
| CNSA 2.0 | kdf `0x04` PBKDF2-HMAC-SHA384 | mode 3 only | as FIPS | 14 characters |

### 12.1 Builds backed by a validated module

An implementation whose cryptography runs in a FIPS 140-3 validated module (the reference core's `fips` build uses
AWS-LC FIPS, CMVP certificate #5596) MUST refuse, with `NotApproved`, every operation its module does not approve:
X-Wing (X25519 is not an approved KEM component), the legacy formats of section 8 (their key derivations predate these
rules), PBKDF2 passwords under 14 bytes, and AES-GCM encryption with an IV the module did not generate. Such builds
default to the CNSA 2.0 profile. Opening a Standard-profile passphrase or mode-3 file that meets those rules is allowed
(AES-GCM decryption with an external IV is an approved service).

### 12.2 Required profile on read
A reader MAY be configured with a minimum profile and MUST then refuse, before any key derivation, a file whose
algorithms fall below it: X-Wing files are Standard; files whose hash (section 4) is SHA-384 are CNSA 2.0; other v3
files are FIPS. The IV flag plays no part in this judgement. The reference CLI exposes it as
`scalarpsi decrypt --require-profile cnsa2`.

A profile name describes the algorithms used, not a certification of the product. See `core/docs/FIPS_PROFILE.md`
for the exact claim the reference implementation may make.

