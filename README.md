# ByteMark

ByteMark embeds metadata and a message in any file without changing its
original bytes, then reads them back from a trailer appended at the end of
the file. The default payload is obfuscated with a SHA-256 based XOR stream
and protected by a checksum. That is obfuscation only, **not encryption**.
The `--raw` mode stores plain JSON (with an internal checksum field).

ByteMark is a single-file C+ script (`bytemark.cp`), not a standalone binary.
It needs the C+ runtime. Installing it as a command through the registry
needs C+ **1.7.0 or newer** (app package support); the script itself runs on
C+ 1.6.1+.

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
ByteMark :: v1.2.0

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
| `--compress` | zlib-compress the payload (obfuscated mode only) |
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

## Trailer format

```text
<payload><bytemark_OBF_V2:><8-digit payload length>
<payload><bytemark_RAW_V2:><8-digit payload length>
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
- Trailer V2 files written by older ByteMark versions remain readable.

## Development

```sh
bash tests/run.sh        # needs cplus on PATH and python3
```

The suite covers roundtrips (obfuscated/raw/compressed), NUL content,
legacy V2 trailers, malformed and tampered payloads, risky-format guards,
search modes, colors, the native viewer, scanning, sidecars, backup /
dry-run / output modes, stdin messages, batch runs, mtime preservation,
and attachment extraction (including path-traversal containment).

## License

MIT.
