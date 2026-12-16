# ByteMark

ByteMark embeds metadata and a message in any file without changing its
original bytes, then reads them back from a trailer appended at the end of
the file. The default payload is obfuscated with a SHA-256 based XOR stream
and protected by a checksum. That is obfuscation only, **not encryption**.
The `--raw` mode stores plain JSON (with an internal checksum field).

ByteMark is a single-file C+ script (`bytemark.cp`), not a standalone binary.
It needs the C+ runtime. Installing it as a command through the registry
needs C+ **1.7.0 or newer** (app package support); the script itself runs on
C+ 1.6.1+. The encryption, signing, and steganography features
(`--encrypt`, `--sign`, `--keygen`, `--stego`) additionally need C+ **1.7.2 or newer** built with OpenSSL
(`crypto.aes_gcm_*` and `crypto.ed25519_*`); on older cores they fail with a
clear "needs C+ >= 1.7.2" message while everything else keeps working.

## Installation

```sh
cplus install bytemark
```

This installs the module to `~/.local/share/cplus/modules/bytemark.cp` and
creates the `bytemark` command in `~/.local/bin` (in `$PREFIX/bin` on
Termux). Make sure that directory is on your `PATH`.

```sh
bytemark foto.png --read-meta
cplus update bytemark        # update module and launcher
cplus uninstall --yes bytemark
```

Uninstall only removes the launcher while it still carries the
`# cplus-app-launcher: bytemark` marker.

Run from source without installing:

```sh
cplus bytemark.cp foto.png --read-meta
```

## Usage

```text
ByteMark :: v1.4.0

bytemark <file> [options]                view file (native hex viewer by default)
bytemark <file> --inject [options]       add or update metadata/message
bytemark <file> --read-meta              show metadata and message
bytemark <file> --search <text>          search metadata/message (case-insensitive by default)
bytemark <file> --get <key>              print one metadata value (or "message")
bytemark <file> --remove <key>           remove a metadata key (rewrites the trailer)
bytemark <file> --clear-msg              clear the message (rewrites the trailer)
bytemark <file> --clear-meta             clear all metadata (rewrites the trailer)
bytemark <file> --extract <name|all>     extract stored attachments
bytemark <file> --verify                 check trailer integrity
bytemark <file> --strip-meta             remove trailer, restoring the original bytes
bytemark <dir>  --scan [--recursive]     list files that carry a trailer
bytemark --keygen <private-file>         generate an Ed25519 signing key pair
```

Examples:

```sh
bytemark example.png --inject --msg "release notes" --meta "version=1.0"
bytemark example.png --inject --msg-file notes.txt --attach logo.png
bytemark example.png --read-meta
bytemark example.png --search RELEASE
bytemark example.png --get version
bytemark example.png --remove version
bytemark example.png --extract logo.png --output ./logo.png
bytemark example.png --verify
bytemark example.png --strip-meta
bytemark photos/ --scan --recursive
printf '%s' "$PASSPHRASE" > pass.txt && chmod 600 pass.txt
bytemark diary.bin --inject --encrypt --passphrase-file pass.txt --msg "private"
bytemark diary.bin --read-meta --passphrase-file pass.txt
bytemark --keygen ~/.bytemark-sign.key
bytemark example.png --inject --sign --private-key ~/.bytemark-sign.key --msg "release"
bytemark example.png --verify --trusted-key ~/.bytemark-sign.key.pub
bytemark photo.bmp --inject --stego --passphrase-file pass.txt --msg "hidden"
bytemark photo.bmp --read-meta --stego --passphrase-file pass.txt
bytemark photo.bmp --strip-meta --stego --passphrase-file pass.txt
```

Injecting into a file that already has a trailer preserves the existing
metadata, message, and attachments, then applies the new values. Without
`--raw` or `--obfuscate`, the existing storage mode is preserved on update.
Trailer replacement is atomic for files up to 64 MiB (same-directory temp
file + rename); larger files are rewritten in place with a warning. The
original modification time is preserved unless `--no-preserve-times` is used.

### Options

| Option | Meaning |
|---|---|
| `--msg <text>` | message text (inject) |
| `--msg-file <path\|->` | message from a file, or from stdin with `-` |
| `--meta <key=value>` | metadata pair, repeatable (inject) |
| `--attach <path>` | attach a binary file, repeatable (inject) |
| `--raw` | plain JSON payload with `_checksum` field |
| `--obfuscate` | force obfuscated storage when updating |
| `--compress` | zlib-compress the payload (obfuscated/encrypted only) |
| `--encrypt` | store the payload AES-256-GCM encrypted (needs a passphrase) |
| `--stego` | embed in BMP/WAV carrier LSBs instead of a trailer (file size unchanged; passphrase required; always encrypted) |
| `--passphrase <text>` | passphrase for `--encrypt` (visible in the process list; prefer the file/env options) |
| `--passphrase-file <path>` | read the passphrase from a file (first line) |
| `--sign` | attach an Ed25519 signature over the file bytes + payload |
| `--private-key <file>` | private key file for `--sign` (see `--keygen`) |
| `--trusted-key <file>` | public key file to verify signatures against instead of the embedded key |
| `--keygen <private-file>` | generate an Ed25519 key pair; also writes `<private-file>.pub` |
| `--force` | allow risky containers / replace unreadable trailers |
| `--case-sensitive` | search case-sensitively (default: insensitive) |
| `--regex` | search text is a POSIX ERE pattern |
| `--tool <native\|xxd\|hexdump\|cat>` | viewer tool (default: native) |
| `--head <n>`, `--tail <n>` | first/last *n* viewer lines |
| `--backup` | write `<file>.bak` before modifying in place |
| `--dry-run` | report what would change without writing |
| `--output <path>` | write the result to `<path>` instead of in place |
| `--sidecar[=<path>]` | store metadata in `<file>.bytemark.json` instead of a trailer |
| `--no-preserve-times` | do not restore the original modification time |
| `--json` | machine-readable output |
| `--quiet` | suppress informational output |
| `--color=<auto\|always\|never>`, `--no-color` | color control (honors `NO_COLOR`, `FORCE_COLOR`, `TERM=dumb`) |
| `-h, --help`, `-v, --version` | help / version |
| `--` | treat following arguments as file names |

Multiple files can be processed in one run for `--read-meta`, `--search`,
`--get`, `--verify`, `--strip-meta`, `--inject`, edits, `--extract`, and the
viewer. `--json` then emits one JSON object per file.

### Risky formats

Appending a trailer can break containers that keep indexes at the end of
the file. ZIP (including DOCX/XLSX/EPUB/JAR), gzip, bzip2, xz, 7z, and RAR
are detected by magic bytes and refused unless `--force` is passed. PDF
gets a warning. `--strip-meta` always restores the exact original bytes.

### Sidecar mode

With `--sidecar`, metadata lives in `<file>.bytemark.json` (or the given
path) and the target file is never modified. Use `--sidecar` with
`--inject`, `--read-meta`, `--search`, `--get`, `--verify`, `--extract`,
and `--strip-meta` (which deletes the sidecar file).

### Encryption and signatures (P3, needs C+ 1.7.2+)

`--encrypt` stores the payload in a `bytemark_ENC_V3:` trailer encrypted
with **AES-256-GCM**. The key is derived from the passphrase with
PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt, random 12-byte
nonce per write). The passphrase comes from `--passphrase-file`, then
`--passphrase`, then the `BYTEMARK_PASSPHRASE` environment variable.
Reading, searching, editing, or verifying an encrypted trailer needs the
correct passphrase; `--strip-meta` removes it without one. Updating an
encrypted trailer without a readable passphrase is refused (pass `--force`
to discard it). Without `--raw`/`--obfuscate`/`--encrypt`, the existing
storage mode is preserved on update, so an encrypted trailer stays
encrypted.

`--keygen <file>` creates an Ed25519 key pair: the private key is written
as 64 hex characters with mode `0600`, the public key to `<file>.pub`.
`--inject/--remove/--clear-* --sign --private-key <file>` attaches an
Ed25519 signature (`_signature`, `_public_key`, `_signature_alg` fields)
over the domain string `bytemark-sig-v1`, the SHA-256 of the file bytes
before the trailer, and the payload JSON. Any change to the host bytes or
the payload then fails verification. When reading, the signature is checked
against the embedded public key ("embedded key") or, with
`--trusted-key <file>`, against your pinned key ("trusted key") — prefer
the trusted key when the sender's key is known out of band. An unsigned
update of a signed payload drops the signature with a warning. Signing
supports host files up to 64 MiB.

### Steganographic LSB mode (P4, needs C+ 1.7.2+)

`--stego` embeds the payload (zlib-compressed when that helps, then
AES-256-GCM encrypted like `--encrypt`) in the **least significant bit of
carrier bytes**, instead of appending a trailer. Supported carriers are
uncompressed 24/32-bit BMP pixel data and PCM WAV sample data; other
formats are refused. The file size never changes, no magic or footer is
written, and the bits are scattered over the carrier at positions derived
from the passphrase (PBKDF2 key + a stride permutation seeded by the
passphrase and the immutable file header). A 48-byte whitened bootstrap
(check bytes, payload length, iterations, salt, nonce) tells the reader
where the payload begins.

A passphrase is mandatory (`--passphrase-file`, `--passphrase`, or
`BYTEMARK_PASSPHRASE`). With a wrong passphrase, a stego file reads
exactly like a clean file ("no metadata found") — there is no marker that
reveals a payload exists. Capacity is one bit per carrier byte, so a
1-megapixel BMP holds roughly 375 KB of payload; `--dry-run` reports the
need before anything is written, and reads/edits/verification/get/search/
extract all work through the usual commands with `--stego` added.
`--scan` cannot discover stego payloads (that is the point) and refuses
the flag. Do not mix modes: a file with a normal trailer is refused for
`--stego`, and a normal trailer appended afterwards invalidates the
hidden payload.

Be honest about the limits: no size change, no footer, and no plaintext
magic hide the payload from casual inspection, `strings`, and size
checks — but anyone holding the original file can diff LSBs, statistical
LSB steganalysis may notice, and **any re-encode, resize, or format
conversion destroys the payload**. `--strip-meta --stego` randomizes the
used carrier LSBs (passphrase required); the original carrier bits are
not recoverable afterwards.

## Trailer format

```text
<payload><bytemark_OBF_V2:><8-digit payload length>
<payload><bytemark_RAW_V2:><8-digit payload length>
<payload><bytemark_ENC_V3:><8-digit payload length>
```

The payload object is:

```json
{
  "updated_at": "2026-12-15 16:00:00",
  "meta": {"key": "value"},
  "message": "text",
  "attachments": [{"name": "file.bin", "size": 123, "data": "<base64>"}]
}
```

- **Obfuscated**: base64 of `salt(8) || checksum(16 hex) || ciphertext`.
  The XOR stream derives each 32-byte block from
  `SHA256("bytemark::cplus-1.5.4::shield:<salt>:<counter>")`.
  With `--compress`, the plain bytes are zlib data instead of JSON
  (detected by the `0x78` zlib header on read).
- **Raw**: the JSON object plus a `"_checksum"` field holding the first 16
  hex digits of the SHA-256 of the object without that field. Legacy raw
  payloads without `_checksum` are still readable and reported as
  "unchecked". Because the checksum lives inside the JSON, older ByteMark
  versions can still read new raw payloads.
- **Encrypted**: base64 of `salt(16) || nonce(12) || iterations(4, BE) ||
  ciphertext || tag(16)`; AES-256-GCM with the PBKDF2-derived key and the
  associated data `bytemark-enc-v3`. With `--compress`, the encrypted
  plaintext is zlib data instead of JSON.
- **Steganographic**: no trailer at all. A 48-byte whitened bootstrap
  (8-byte passphrase check, version, flags, payload length and iterations
  as u32be, salt16, nonce12) followed by raw `ciphertext || tag(16)`
  (AES-256-GCM, AAD `bytemark-stego-v1`), embedded MSB-first in carrier
  LSBs in passphrase-derived stride order.
- Trailer V2 files written by older ByteMark versions remain readable.

## Development

```sh
bash tests/run.sh        # needs cplus on PATH and python3
```

The suite covers roundtrips (obfuscated/raw/compressed), NUL content,
legacy V2 trailers, malformed and tampered payloads, risky-format guards,
search modes, colors, the native viewer, scanning, sidecars, backup /
dry-run / output modes, stdin messages, batch runs, mtime preservation,
attachment extraction (including path-traversal containment), Ed25519
keygen/sign/trusted-key verification, and AES-256-GCM encrypted trailers
(passphrase file/env, wrong-passphrase and tamper rejection), and
steganographic BMP/WAV LSB embedding (size-identical roundtrips, LSB-only
diffs, wrong-passphrase invisibility, capacity limits, randomized strip).

## License

MIT.
