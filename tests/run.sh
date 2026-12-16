#!/usr/bin/env bash
# ByteMark regression tests. Run: bash tests/run.sh
# Requires cplus (>= 1.6.1) on PATH and python3 to build test trailers.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="$HERE/../bytemark.cp"
CPLUS_BIN=${CPLUS_BIN:-cplus}
PASS=0
FAIL=0
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

bm() { "$CPLUS_BIN" "$TOOL" "$@"; }

ok() { PASS=$((PASS + 1)); echo "  ok    $*"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL  $*"; }

check_eq() { # name, expected, actual
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected [$2], got [$3])"; fi
}
check_rc() { # name, expected, actual
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (expected rc=$2, got rc=$3)"; fi
}
check_contains() { # name, haystack, needle
    case "$2" in *"$3"*) ok "$1" ;; *) bad "$1 (output does not contain [$3])" ;; esac
}
check_not_contains() { # name, haystack, needle
    case "$2" in *"$3"*) bad "$1 (output unexpectedly contains [$3])" ;; *) ok "$1" ;; esac
}

ESC=$(printf '\033')
has_esc() { case "$1" in *"$ESC"*) return 0 ;; *) return 1 ;; esac }

# Small PNG fixture with NUL bytes so binary paths are exercised.
python3 - "$TMP/base.png" <<'PY'
import struct, sys, zlib
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
w = h = 2
raw = b"\x00\x00\x00\x00\x00\xff\xff\xff\x00\xff\x00\x00"
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
open(sys.argv[1], "wb").write(png)
PY

echo "== version, help, argument errors"
out=$(bm --version); rc=$?
check_eq "--version output" "bytemark 1.4.0" "$out"
check_rc "--version exit code" 0 $rc
out=$(bm --help); rc=$?
check_contains "--help mentions inject" "$out" "--inject"
check_rc "--help exit code" 0 $rc
bm --frobnicate "$TMP/base.png" >/dev/null 2>&1; check_rc "unknown option rejected" 1 $?
bm "$TMP/base.png" --search >/dev/null 2>&1; check_rc "missing --search value rejected" 1 $?
bm --color=banana "$TMP/base.png" >/dev/null 2>&1; check_rc "invalid --color rejected" 1 $?

echo "== obfuscated roundtrip"
cp "$TMP/base.png" "$TMP/a.png"
out=$(bm "$TMP/a.png" --inject --msg "hello world" --meta "k=v" --meta "n=2") && \
    ok "inject obfuscated" || bad "inject obfuscated"
out=$(bm "$TMP/a.png" --read-meta)
check_contains "read-meta shows metadata" "$out" "k : v"
check_contains "read-meta shows message" "$out" "hello world"
check_contains "read-meta labels obfuscation honestly" "$out" "not encryption"
check_not_contains "piped output has no color by default" "$out" "$ESC"
out=$(bm "$TMP/a.png" --verify); rc=$?
check_contains "verify reports OK" "$out" "trailer OK"
check_rc "verify exit code" 0 $rc
bm "$TMP/a.png" --inject --msg "new message" >/dev/null
out=$(bm "$TMP/a.png" --read-meta)
check_contains "update keeps old metadata" "$out" "n : 2"
check_contains "update replaces message" "$out" "new message"
bm "$TMP/a.png" --strip-meta >/dev/null
cmp -s "$TMP/a.png" "$TMP/base.png" && ok "strip restores original bytes" || bad "strip restores original bytes"
if ls "$TMP" | grep -q 'cplus-tmp'; then bad "no temporary files left behind"; else ok "no temporary files left behind"; fi

echo "== raw mode and checksum"
cp "$TMP/base.png" "$TMP/raw.bin"
bm "$TMP/raw.bin" --inject --raw --msg "plain" --meta "x=1" >/dev/null
out=$(bm "$TMP/raw.bin" --read-meta)
check_contains "raw readable" "$out" "plain"
check_contains "raw integrity verified" "$out" "checksum verified"
out=$(bm "$TMP/raw.bin" --read-meta --json)
printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["mode"]=="raw" and d["integrity"]=="ok" and d["message"]=="plain" and d["meta"]["x"]=="1"' \
    && ok "raw JSON output shape" || bad "raw JSON output shape"
# Updating without --raw/--obfuscate keeps the storage mode.
bm "$TMP/raw.bin" --inject --msg "still plain" >/dev/null
out=$(bm "$TMP/raw.bin" --verify --json)
printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["mode"]=="raw"' \
    && ok "update preserves raw mode" || bad "update preserves raw mode"
bm "$TMP/raw.bin" --inject --obfuscate --msg "now hidden" >/dev/null
out=$(bm "$TMP/raw.bin" --verify --json)
printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["mode"]=="obfuscated"' \
    && ok "--obfuscate switches mode" || bad "--obfuscate switches mode"
bm "$TMP/raw.bin" --strip-meta >/dev/null
cmp -s "$TMP/raw.bin" "$TMP/base.png" && ok "raw strip clean" || bad "raw strip clean"
# Tampering with a checksummed raw payload must be detected.
cp "$TMP/base.png" "$TMP/tamper.bin"
bm "$TMP/tamper.bin" --inject --raw --msg "plain data" >/dev/null
python3 - "$TMP/tamper.bin" <<'PY'
import sys
p = sys.argv[1]
d = open(p, "rb").read()
i = d.rfind(b"plain")
open(p, "wb").write(d[:i] + b"PLAIN" + d[i+5:])
PY
bm "$TMP/tamper.bin" --verify >/dev/null 2>&1; check_rc "tampered raw payload rejected" 1 $?
bm "$TMP/tamper.bin" --strip-meta >/dev/null
cmp -s "$TMP/tamper.bin" "$TMP/base.png" && ok "strip tampered raw trailer" || bad "strip tampered raw trailer"

echo "== legacy trailers"
cp "$TMP/base.png" "$TMP/legacy-raw.bin"
python3 - "$TMP/legacy-raw.bin" <<'PY'
import json, sys
p = sys.argv[1]
base = open(p, "rb").read()
body = json.dumps({"updated_at": "2024-01-01 00:00:00", "meta": {"old": "yes"}, "message": "legacy raw"}, separators=(",", ":")).encode()
open(p, "wb").write(base + body + b"bytemark_RAW_V2:" + b"%08d" % len(body))
PY
out=$(bm "$TMP/legacy-raw.bin" --read-meta)
check_contains "legacy raw readable" "$out" "legacy raw"
check_contains "legacy raw marked unchecked" "$out" "legacy raw payload without checksum"
bm "$TMP/legacy-raw.bin" --verify >/dev/null; check_rc "legacy raw verifies (unchecked)" 0 $?

cp "$TMP/base.png" "$TMP/legacy.bin"
python3 - "$TMP/legacy.bin" <<'PY'
# Rebuilds the pre-refactor V2 obfuscation (manual bit XOR loop output).
import base64, hashlib, sys
p = sys.argv[1]
base = open(p, "rb").read()
pepper = "bytemark::cplus-1.5.4::shield"
plain = '{"updated_at":"2024-01-01 00:00:00","meta":{"lama":"ya"},"message":"legacy"}'.encode()
salt = bytes(range(8))
out = bytearray()
for i in range(0, len(plain), 32):
    block = plain[i:i + 32]
    key = hashlib.sha256(("%s:%s:%d" % (pepper, salt.decode("latin1"), i // 32)).encode("latin1")).digest()
    out += bytes(a ^ b for a, b in zip(block, key))
checksum = hashlib.sha256(salt + plain).hexdigest()[:16].encode()
body = base64.b64encode(salt + checksum + bytes(out))
open(p, "wb").write(base + body + b"bytemark_OBF_V2:" + b"%08d" % len(body))
PY
out=$(bm "$TMP/legacy.bin" --read-meta)
check_contains "legacy obfuscated trailer readable" "$out" "legacy"

echo "== malformed trailers"
craft() { # file, body
    python3 - "$1" "$2" <<'PY'
import sys
p, body = sys.argv[1], sys.argv[2].encode()
base = open(p, "rb").read()
base = base.split(b"bytemark_RAW_V2:")[0]
base = base.split(b"bytemark_OBF_V2:")[0]
open(p, "wb").write(base + body + b"bytemark_RAW_V2:" + b"%08d" % len(body))
PY
}
for body in '[]' '{"meta":[]}' '{"message":5}' '{"updated_at":[]}' '{"attachments":[{"name":1}]}' '{"_checksum":5}'; do
    cp "$TMP/base.png" "$TMP/craft.bin"
    craft "$TMP/craft.bin" "$body"
    bm "$TMP/craft.bin" --read-meta >/dev/null 2>&1
    check_rc "trailer $body rejected" 1 $?
    bm "$TMP/craft.bin" --strip-meta >/dev/null
    cmp -s "$TMP/craft.bin" "$TMP/base.png" && ok "strip trailer $body" || bad "strip trailer $body"
done

cp "$TMP/base.png" "$TMP/corrupt.bin"
python3 - "$TMP/corrupt.bin" <<'PY'
import sys
p = sys.argv[1]
base = open(p, "rb").read()
open(p, "wb").write(base + b"A" * 16 + b"bytemark_OBF_V2:00000016")
PY
bm "$TMP/corrupt.bin" --read-meta >/dev/null 2>&1
check_rc "obfuscated checksum mismatch rejected" 1 $?
bm "$TMP/corrupt.bin" --strip-meta >/dev/null
cmp -s "$TMP/corrupt.bin" "$TMP/base.png" && ok "strip corrupt trailer" || bad "strip corrupt trailer"

cp "$TMP/base.png" "$TMP/badlen.bin"
printf 'bytemark_RAW_V2:99999999' >> "$TMP/badlen.bin"
bm "$TMP/badlen.bin" --read-meta >/dev/null 2>&1
check_rc "invalid trailer length rejected" 1 $?
bm "$TMP/badlen.bin" --strip-meta >/dev/null 2>&1
check_rc "strip refuses invalid length" 1 $?

echo "== risky container formats"
python3 - "$TMP/x.gz" "$TMP/x.zip" <<'PY'
import gzip, sys, zipfile
open(sys.argv[1], "wb").write(gzip.compress(b"hello gzip"))
with zipfile.ZipFile(sys.argv[2], "w") as z:
    z.writestr("a.txt", "hi")
PY
for f in "$TMP/x.gz" "$TMP/x.zip"; do
    name=$(basename "$f")
    cp "$f" "$f.orig"
    bm "$f" --inject --msg x >/dev/null 2>&1
    check_rc "guard refuses $name" 1 $?
    bm "$f" --inject --msg x --force >/dev/null
    out=$(bm "$f" --read-meta)
    check_contains "force inject $name" "$out" "[Message]"
    bm "$f" --strip-meta >/dev/null
    cmp -s "$f" "$f.orig" && ok "force roundtrip $name" || bad "force roundtrip $name"
done

echo "== NUL content"
python3 - "$TMP/nul.bin" <<'PY'
import sys
open(sys.argv[1], "wb").write(b"A\x00B\x00C" * 1000)
PY
bm "$TMP/nul.bin" --inject --msg "nul" >/dev/null
bm "$TMP/nul.bin" --read-meta | grep -q "nul" && ok "inject into NUL content" || bad "inject into NUL content"
bm "$TMP/nul.bin" --strip-meta >/dev/null
python3 - "$TMP/nul.bin" <<'PY'
import sys
sys.exit(0 if open(sys.argv[1], "rb").read() == b"A\x00B\x00C" * 1000 else 1)
PY
check_rc "NUL content intact after strip" 0 $?

echo "== get, remove, clear"
cp "$TMP/base.png" "$TMP/edit.png"
bm "$TMP/edit.png" --inject --msg "editable" --meta "keep=1" --meta "drop=2" >/dev/null
out=$(bm "$TMP/edit.png" --get keep); check_eq "get existing key" "1" "$out"
out=$(bm "$TMP/edit.png" --get message); check_eq "get message" "editable" "$out"
bm "$TMP/edit.png" --get missing >/dev/null 2>&1; check_rc "get missing key fails" 1 $?
bm "$TMP/edit.png" --remove drop >/dev/null
out=$(bm "$TMP/edit.png" --read-meta)
check_not_contains "removed key is gone" "$out" "drop"
check_contains "kept key remains" "$out" "keep : 1"
bm "$TMP/edit.png" --clear-msg >/dev/null
out=$(bm "$TMP/edit.png" --get message); check_eq "clear-msg empties message" "" "$out"
bm "$TMP/edit.png" --clear-meta >/dev/null
out=$(bm "$TMP/edit.png" --read-meta)
check_not_contains "clear-meta removes metadata" "$out" "[Metadata]"
bm "$TMP/edit.png" --strip-meta >/dev/null
cmp -s "$TMP/edit.png" "$TMP/base.png" && ok "edit roundtrip restores bytes" || bad "edit roundtrip restores bytes"
cp "$TMP/base.png" "$TMP/no-trailer.png"
bm "$TMP/no-trailer.png" --remove x >/dev/null 2>&1; check_rc "edit without trailer fails" 1 $?

echo "== search variants"
cp "$TMP/base.png" "$TMP/search.png"
bm "$TMP/search.png" --inject --msg "Hello World
second LINE here" --meta "Title=My Document" >/dev/null
out=$(bm "$TMP/search.png" --search hello)
check_contains "search is case-insensitive by default" "$out" "[Message line 1]"
out=$(bm "$TMP/search.png" --search HELLO --case-sensitive)
check_not_contains "case-sensitive search misses" "$out" "[Message line"
out=$(bm "$TMP/search.png" --search "here$" --regex)
check_contains "regex search (insensitive) hits" "$out" "[Message line 2]"
out=$(bm "$TMP/search.png" --search "document" --json)
printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["matches"] and d["matches"][0]["field"]=="meta" and d["case_sensitive"]==False' \
    && ok "search JSON shape" || bad "search JSON shape"
bm "$TMP/search.png" --search "[" --regex >/dev/null 2>&1; check_rc "invalid regex rejected" 1 $?
out=$(bm "$TMP/search.png" --search "zzz-no-match")
check_contains "no-match search reports cleanly" "$out" "(no matches)"

echo "== colors and environment"
out=$(bm "$TMP/search.png" --read-meta --color=always)
if has_esc "$out"; then ok "--color=always emits ANSI codes"; else bad "--color=always emits ANSI codes"; fi
out=$(bm "$TMP/search.png" --read-meta --color=never)
if has_esc "$out"; then bad "--color=never emits no ANSI codes"; else ok "--color=never emits no ANSI codes"; fi
out=$(bm "$TMP/search.png" --read-meta --no-color)
if has_esc "$out"; then bad "--no-color emits no ANSI codes"; else ok "--no-color emits no ANSI codes"; fi
out=$(NO_COLOR=1 bm "$TMP/search.png" --read-meta --color=always)
if has_esc "$out"; then ok "explicit --color=always wins over NO_COLOR"; else bad "explicit --color=always wins over NO_COLOR"; fi
out=$(FORCE_COLOR=1 bm "$TMP/search.png" --read-meta)
if has_esc "$out"; then ok "FORCE_COLOR enables color in a pipe"; else bad "FORCE_COLOR enables color in a pipe"; fi
out=$(bm "$TMP/search.png" --search hello --color=always)
if has_esc "$out"; then ok "search highlights with color"; else bad "search highlights with color"; fi

echo "== native hex viewer"
out=$(bm "$TMP/search.png" --head 2)
check_contains "native viewer shows offsets" "$out" "00000000"
check_contains "native viewer shows PNG magic" "$out" "89 50 4e 47"
first_line=$(printf '%s\n' "$out" | head -1)
case "$first_line" in *"|"*) ok "native viewer prints ASCII column" ;; *) bad "native viewer prints ASCII column" ;; esac
out=$(bm "$TMP/search.png" --tail 1)
check_contains "viewer marks trailer start" "$out" "ByteMark trailer starts here"
out=$(bm "$TMP/search.png" --tool cat --head 1)
check_not_contains "external cat tool still works" "$out" "bytemark_OBF"

echo "== scan"
mkdir -p "$TMP/tree/sub"
cp "$TMP/search.png" "$TMP/tree/one.png"
cp "$TMP/search.png" "$TMP/tree/sub/two.png"
printf 'plain' > "$TMP/tree/plain.txt"
out=$(bm "$TMP/tree" --scan)
check_contains "scan finds top-level file" "$out" "one.png"
check_not_contains "scan without --recursive skips subdirs" "$out" "two.png"
out=$(bm "$TMP/tree" --scan --recursive)
check_contains "recursive scan finds nested file" "$out" "two.png"
out=$(bm "$TMP/tree" --scan --recursive --json)
printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["count"]==2' \
    && ok "scan JSON count" || bad "scan JSON count"
out=$(bm "$TMP/tree/plain.txt" --scan)
check_contains "scan of plain file finds nothing" "$out" "No files with ByteMark trailers"

echo "== sidecar mode"
cp "$TMP/base.png" "$TMP/side.png"
bm "$TMP/side.png" --inject --sidecar --msg "sidecar note" --meta "k=v" >/dev/null
cmp -s "$TMP/side.png" "$TMP/base.png" && ok "sidecar inject leaves target untouched" || bad "sidecar inject leaves target untouched"
[ -f "$TMP/side.png.bytemark.json" ] && ok "sidecar file created" || bad "sidecar file created"
out=$(bm "$TMP/side.png" --read-meta --sidecar)
check_contains "sidecar read-back" "$out" "sidecar note"
out=$(bm "$TMP/side.png" --search SIDECAR --sidecar)
check_contains "sidecar search" "$out" "[Message line 1]"
bm "$TMP/side.png" --strip-meta --sidecar >/dev/null
[ ! -e "$TMP/side.png.bytemark.json" ] && ok "sidecar strip removes sidecar file" || bad "sidecar strip removes sidecar file"

echo "== backup, dry-run, output, quiet"
cp "$TMP/base.png" "$TMP/backup.png"
bm "$TMP/backup.png" --inject --msg one --backup >/dev/null
cmp -s "$TMP/backup.png.bak" "$TMP/base.png" && ok "backup holds original bytes" || bad "backup holds original bytes"
before=$(sha256sum "$TMP/backup.png" | cut -d' ' -f1)
out=$(bm "$TMP/backup.png" --inject --msg two --dry-run)
check_contains "dry-run is announced" "$out" "[dry-run]"
after=$(sha256sum "$TMP/backup.png" | cut -d' ' -f1)
check_eq "dry-run does not modify the file" "$before" "$after"
bm "$TMP/backup.png" --inject --msg two --dry-run --output "$TMP/never.png" >/dev/null
[ ! -e "$TMP/never.png" ] && ok "dry-run creates no output file" || bad "dry-run creates no output file"
bm "$TMP/backup.png" --strip-meta --output "$TMP/stripped.png" >/dev/null
cmp -s "$TMP/stripped.png" "$TMP/base.png" && ok "strip --output writes clean copy" || bad "strip --output writes clean copy"
bm "$TMP/backup.png" --verify >/dev/null && ok "strip --output leaves source intact" || bad "strip --output leaves source intact"
out=$(bm "$TMP/backup.png" --inject --msg quiet-test --quiet)
check_eq "quiet suppresses success output" "" "$out"

echo "== stdin message, batch, dash separator"
cp "$TMP/base.png" "$TMP/stdin.png"
printf 'from stdin\nsecond line\n' | bm "$TMP/stdin.png" --inject --msg-file - >/dev/null
out=$(bm "$TMP/stdin.png" --get message)
check_contains "message read from stdin" "$out" "second line"
cp "$TMP/stdin.png" "$TMP/batch-a.png"
cp "$TMP/stdin.png" "$TMP/batch-b.png"
bm "$TMP/batch-a.png" "$TMP/batch-b.png" --verify >/dev/null; check_rc "batch verify succeeds" 0 $?
out=$(bm "$TMP/batch-a.png" "$TMP/batch-b.png" --verify)
check_contains "batch verify reports both files" "$out" "batch-b.png"
cp "$TMP/base.png" "$TMP/batch-plain.png"
bm "$TMP/batch-a.png" "$TMP/batch-plain.png" --verify >/dev/null 2>&1; check_rc "batch verify fails if any file fails" 1 $?
cp "$TMP/stdin.png" "$TMP/-dash.bin"
out=$(cd "$TMP" && bm --verify -- -dash.bin); rc=$?
check_contains "dash separator treats -dash.bin as a file" "$out" "-dash.bin"
check_rc "dash separator exit code" 0 $rc

echo "== modification time preservation"
cp "$TMP/base.png" "$TMP/mtime.png"
touch -d @1000000000 "$TMP/mtime.png"
bm "$TMP/mtime.png" --inject --msg "time test" >/dev/null
mtime_now=$(stat -c %Y "$TMP/mtime.png")
check_eq "mtime preserved across inject" "1000000000" "$mtime_now"
bm "$TMP/mtime.png" --inject --msg "time test 2" --no-preserve-times >/dev/null
mtime_new=$(stat -c %Y "$TMP/mtime.png")
if [ "$mtime_new" != "1000000000" ]; then ok "--no-preserve-times updates mtime"; else bad "--no-preserve-times updates mtime"; fi

echo "== compression and attachments"
if "$CPLUS_BIN" -e 'import "compression_native"; let z = compression_native.zlib_compress("hello hello hello"); print(z != nil)' 2>/dev/null | grep -q true; then
    cp "$TMP/base.png" "$TMP/comp.png"
    python3 -c "open('$TMP/bigmsg.txt','w').write('abcd ' * 4000)"
    bm "$TMP/comp.png" --inject --compress --msg-file "$TMP/bigmsg.txt" >/dev/null
    out=$(bm "$TMP/comp.png" --read-meta)
    check_contains "compressed payload roundtrip" "$out" "abcd abcd abcd"
    check_contains "compressed mode reported" "$out" "zlib-compressed"
    len_before=$(stat -c %s "$TMP/comp.png")
    bm "$TMP/comp.png" --inject --msg "small again" >/dev/null
    out=$(bm "$TMP/comp.png" --verify --json)
    printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["compressed"]==True' \
        && ok "update preserves compression" || bad "update preserves compression"
    bm "$TMP/comp.png" --strip-meta >/dev/null
    cmp -s "$TMP/comp.png" "$TMP/base.png" && ok "compressed strip restores bytes" || bad "compressed strip restores bytes"
else
    ok "compression tests skipped (cplus built without zlib)"
fi

printf 'bin\x00\x01\x02data' > "$TMP/blob.bin"
cp "$TMP/base.png" "$TMP/attach.png"
bm "$TMP/attach.png" --inject --msg "with attachment" --attach "$TMP/blob.bin" >/dev/null
out=$(bm "$TMP/attach.png" --read-meta)
check_contains "attachment listed in read-meta" "$out" "[Attachments]"
mkdir -p "$TMP/extracted"
bm "$TMP/attach.png" --extract all --output "$TMP/extracted" >/dev/null
cmp -s "$TMP/extracted/blob.bin" "$TMP/blob.bin" && ok "attachment roundtrip including NUL bytes" || bad "attachment roundtrip including NUL bytes"
bm "$TMP/attach.png" --extract blob.bin --output "$TMP/single.bin" >/dev/null
cmp -s "$TMP/single.bin" "$TMP/blob.bin" && ok "single attachment extraction" || bad "single attachment extraction"
bm "$TMP/attach.png" --extract missing.bin >/dev/null 2>&1; check_rc "extract of missing attachment fails" 1 $?
# A hostile attachment name must never escape the output directory.
cp "$TMP/base.png" "$TMP/evil.png"
python3 - "$TMP/evil.png" <<'PY'
import base64, json, sys
p = sys.argv[1]
base = open(p, "rb").read()
body = json.dumps({
    "updated_at": "2024-01-01 00:00:00", "meta": {}, "message": "",
    "attachments": [{"name": "../evil.txt", "size": 1, "data": base64.b64encode(b"x").decode()}]
}, separators=(",", ":")).encode()
open(p, "wb").write(base + body + b"bytemark_RAW_V2:" + b"%08d" % len(body))
PY
mkdir -p "$TMP/evilout"
bm "$TMP/evil.png" --extract all --output "$TMP/evilout" >/dev/null
[ ! -e "$TMP/evil.txt" ] && [ -f "$TMP/evilout/evil.txt" ] && ok "attachment traversal is contained" || bad "attachment traversal is contained"

echo "== P3: keygen, signatures, encryption"
if "$CPLUS_BIN" -e 'import "crypto"; print(len(crypto.ed25519_keygen()["private"]) == 64)' 2>/dev/null | grep -q true; then
    out=$(bm --keygen "$TMP/signer.key"); rc=$?
    check_rc "keygen succeeds" 0 $rc
    [ -f "$TMP/signer.key" ] && [ -f "$TMP/signer.key.pub" ] && ok "keygen writes private and public key" || bad "keygen writes private and public key"
    priv_mode=$(stat -c %a "$TMP/signer.key")
    check_eq "private key file mode is 0600" "600" "$priv_mode"
    bm --keygen "$TMP/signer.key" >/dev/null 2>&1; check_rc "keygen refuses to overwrite" 1 $?
    bm --keygen "$TMP/other.key" >/dev/null

    cp "$TMP/base.png" "$TMP/signed.png"
    bm "$TMP/signed.png" --inject --sign --private-key "$TMP/signer.key" --msg "signed payload" --meta "a=1" >/dev/null
    out=$(bm "$TMP/signed.png" --read-meta)
    check_contains "signed read shows valid signature" "$out" "Ed25519 valid (embedded key)"
    out=$(bm "$TMP/signed.png" --verify --json)
    printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["signature"]=="valid_embedded" and len(d["signature_key"])==64' \
        && ok "verify JSON reports signature" || bad "verify JSON reports signature"
    bm "$TMP/signed.png" --verify --trusted-key "$TMP/signer.key.pub" >/dev/null
    check_rc "trusted key verifies" 0 $?
    bm "$TMP/signed.png" --verify --trusted-key "$TMP/other.key.pub" >/dev/null 2>&1
    check_rc "wrong trusted key rejected" 1 $?
    # Tampering with the host bytes must invalidate the signature.
    cp "$TMP/signed.png" "$TMP/signed-tamper.png"
    python3 - "$TMP/signed-tamper.png" <<'PY'
import sys
p = sys.argv[1]
d = bytearray(open(p, "rb").read())
d[10] ^= 1
open(p, "wb").write(bytes(d))
PY
    bm "$TMP/signed-tamper.png" --verify >/dev/null 2>&1
    check_rc "tampered host bytes invalidate signature" 1 $?
    # Unsigned update drops the signature with a warning.
    out=$(bm "$TMP/signed.png" --inject --msg "unsigned now" 2>&1 >/dev/null)
    check_contains "unsigned update warns about dropped signature" "$out" "signature does not cover"
    out=$(bm "$TMP/signed.png" --verify --json)
    printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["signature"]=="absent"' \
        && ok "signature dropped after unsigned update" || bad "signature dropped after unsigned update"
    # Raw + signed roundtrip (checksum and signature coexist).
    cp "$TMP/base.png" "$TMP/signed-raw.bin"
    bm "$TMP/signed-raw.bin" --inject --raw --sign --private-key "$TMP/signer.key" --msg "raw signed" >/dev/null
    bm "$TMP/signed-raw.bin" --verify >/dev/null
    check_rc "raw signed payload verifies" 0 $?
    bm "$TMP/signed-raw.bin" --strip-meta >/dev/null
    cmp -s "$TMP/signed-raw.bin" "$TMP/base.png" && ok "raw signed strip restores bytes" || bad "raw signed strip restores bytes"
    bm "$TMP/signed.png" --strip-meta >/dev/null
    cmp -s "$TMP/signed.png" "$TMP/base.png" && ok "signed strip restores bytes" || bad "signed strip restores bytes"

    # Encrypted trailer (AES-256-GCM, passphrase via file).
    printf 'correct horse battery staple\n' > "$TMP/pass.txt"
    cp "$TMP/base.png" "$TMP/enc.bin"
    bm "$TMP/enc.bin" --inject --encrypt --passphrase-file "$TMP/pass.txt" --msg "secret note" --meta "k=v" >/dev/null
    out=$(bm "$TMP/enc.bin" --read-meta --passphrase-file "$TMP/pass.txt")
    check_contains "encrypted read-back with passphrase" "$out" "secret note"
    check_contains "encrypted mode reported" "$out" "AES-256-GCM"
    bm "$TMP/enc.bin" --read-meta >/dev/null 2>&1
    check_rc "encrypted read without passphrase fails" 1 $?
    printf 'wrong pass\n' > "$TMP/wrongpass.txt"
    bm "$TMP/enc.bin" --read-meta --passphrase-file "$TMP/wrongpass.txt" >/dev/null 2>&1
    check_rc "encrypted read with wrong passphrase fails" 1 $?
    out=$(bm "$TMP/enc.bin" --verify --passphrase-file "$TMP/pass.txt" --json)
    printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["mode"]=="encrypted" and d["encrypted"]==True and d["ok"]==True' \
        && ok "verify JSON reports encrypted mode" || bad "verify JSON reports encrypted mode"
    out=$(bm "$TMP/enc.bin" --search SECRET --passphrase-file "$TMP/pass.txt")
    check_contains "search works on encrypted payload" "$out" "[Message line 1]"
    # Update without passphrase must refuse to discard the encrypted payload.
    bm "$TMP/enc.bin" --inject --msg "nope" >/dev/null 2>&1
    check_rc "update encrypted without passphrase refused" 1 $?
    # Edit with passphrase keeps encryption; env passphrase works too.
    bm "$TMP/enc.bin" --remove k --passphrase-file "$TMP/pass.txt" >/dev/null
    BYTEMARK_PASSPHRASE='correct horse battery staple' bm "$TMP/enc.bin" --verify >/dev/null
    check_rc "env passphrase decrypts edited trailer" 0 $?
    out=$(BYTEMARK_PASSPHRASE='correct horse battery staple' bm "$TMP/enc.bin" --read-meta)
    check_not_contains "edited encrypted payload lost removed key" "$out" "k : v"
    bm "$TMP/enc.bin" --inject --encrypt --raw --msg x --passphrase-file "$TMP/pass.txt" >/dev/null 2>&1
    check_rc "--encrypt with --raw rejected" 1 $?
    bm "$TMP/enc.bin" --strip-meta >/dev/null
    cmp -s "$TMP/enc.bin" "$TMP/base.png" && ok "encrypted strip without passphrase restores bytes" || bad "encrypted strip without passphrase restores bytes"
    # Encrypted + signed: signature inside the encrypted payload.
    cp "$TMP/base.png" "$TMP/enc-signed.bin"
    bm "$TMP/enc-signed.bin" --inject --encrypt --sign --private-key "$TMP/signer.key" --passphrase-file "$TMP/pass.txt" --msg "both" >/dev/null
    out=$(bm "$TMP/enc-signed.bin" --read-meta --passphrase-file "$TMP/pass.txt")
    check_contains "encrypted+signed read shows signature" "$out" "Ed25519 valid"
    bm "$TMP/enc-signed.bin" --strip-meta >/dev/null
    cmp -s "$TMP/enc-signed.bin" "$TMP/base.png" && ok "encrypted+signed strip restores bytes" || bad "encrypted+signed strip restores bytes"
else
    ok "P3 tests skipped (cplus without ed25519 support, needs >= 1.7.2)"
fi

echo "== P4: steganographic LSB carriers (BMP/WAV)"
if "$CPLUS_BIN" -e 'import "crypto"; print(len(crypto.ed25519_keygen()["private"]) == 64)' 2>/dev/null | grep -q true; then
    python3 - "$TMP/carrier.bmp" "$TMP/carrier.wav" <<'PY'
import struct, sys, wave
w = h = 200
row = ((w * 3 + 3) // 4) * 4
pix = bytearray()
for y in range(h):
    r = bytearray()
    for x in range(w):
        r += bytes([x % 256, y % 256, (x + y) % 256])
    r += b"\x00" * (row - len(r))
    pix += r
hdr = b"BM" + struct.pack("<IHHI", 54 + len(pix), 0, 0, 54) + struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(pix), 2835, 2835, 0, 0)
open(sys.argv[1], "wb").write(hdr + pix)
with wave.open(sys.argv[2], "wb") as f:
    f.setnchannels(1)
    f.setsampwidth(2)
    f.setframerate(44100)
    f.writeframes(b"".join(struct.pack("<h", (i * 7) % 2000 - 1000) for i in range(60000)))
PY
    printf 'stegopass\n' > "$TMP/stego-pass.txt"
    printf 'wrongpass\n' > "$TMP/stego-wrong.txt"

    cp "$TMP/carrier.bmp" "$TMP/stego.bmp"
    bm "$TMP/stego.bmp" --inject --stego --passphrase-file "$TMP/stego-pass.txt" --msg "hidden in pixels" --meta "k=v" --meta "other=x" >/dev/null
    check_rc "stego BMP inject succeeds" 0 $?
    python3 - "$TMP/carrier.bmp" "$TMP/stego.bmp" <<'PY'
import sys
a = open(sys.argv[1], "rb").read()
b = open(sys.argv[2], "rb").read()
assert len(a) == len(b), "size changed"
assert a[:54] == b[:54], "header changed"
diffs = [i for i in range(len(a)) if a[i] != b[i]]
assert diffs, "nothing embedded"
assert all((a[i] ^ b[i]) <= 1 for i in diffs), "non-LSB byte changed"
assert b"bytemark" not in b.lower(), "magic string leaked"
assert a != b
PY
    check_rc "stego BMP: size/header intact, only LSBs changed, no magic" 0 $?
    out=$(bm "$TMP/stego.bmp" --read-meta --stego --passphrase-file "$TMP/stego-pass.txt")
    check_contains "stego BMP read-back" "$out" "hidden in pixels"
    check_contains "stego BMP mode reported" "$out" "Steganographic LSB (BMP"
    out=$(bm "$TMP/stego.bmp" --read-meta)
    check_contains "normal read sees no trailer in stego file" "$out" "No ByteMark metadata/message found"
    out=$(bm "$TMP/stego.bmp" --read-meta --stego --passphrase-file "$TMP/stego-wrong.txt"); rc=$?
    check_contains "wrong passphrase looks like a clean file" "$out" "No ByteMark metadata/message found"
    check_rc "wrong passphrase read exit code" 0 $rc
    out=$(bm "$TMP/stego.bmp" --verify --stego --passphrase-file "$TMP/stego-pass.txt" --json)
    printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["mode"]=="stego-lsb" and d["carrier"]=="BMP" and d["capacity_bytes"]>=d["payload_bytes"]>0 and d["ok"]==True' \
        && ok "stego verify JSON reports carrier and capacity" || bad "stego verify JSON reports carrier and capacity"
    out=$(bm "$TMP/stego.bmp" --search HIDDEN --stego --passphrase-file "$TMP/stego-pass.txt")
    check_contains "search works in stego payload" "$out" "[Message line 1]"
    bm "$TMP/stego.bmp" --remove k --stego --passphrase-file "$TMP/stego-pass.txt" >/dev/null
    check_rc "stego edit (remove) succeeds" 0 $?
    out=$(bm "$TMP/stego.bmp" --read-meta --stego --passphrase-file "$TMP/stego-pass.txt")
    check_not_contains "edited stego payload lost removed key" "$out" "k : v"
    check_contains "edited stego payload keeps other keys" "$out" "other : x"

    cp "$TMP/stego.bmp" "$TMP/stego-tamper.bmp"
    python3 - "$TMP/stego-tamper.bmp" <<'PY'
import sys
p = sys.argv[1]
d = bytearray(open(p, "rb").read())
for i in range(54, 2054):
    d[i] ^= 1
open(p, "wb").write(bytes(d))
PY
    bm "$TMP/stego-tamper.bmp" --verify --stego --passphrase-file "$TMP/stego-pass.txt" >/dev/null 2>&1
    check_rc "tampered carrier LSBs rejected" 1 $?

    bm "$TMP/stego.bmp" --strip-meta --stego --passphrase-file "$TMP/stego-pass.txt" >/dev/null
    check_rc "stego strip succeeds" 0 $?
    out=$(bm "$TMP/stego.bmp" --read-meta --stego --passphrase-file "$TMP/stego-pass.txt")
    check_contains "stripped stego payload reads as clean" "$out" "No ByteMark metadata/message found"
    python3 - "$TMP/carrier.bmp" "$TMP/stego.bmp" <<'PY'
import struct, sys
a = open(sys.argv[1], "rb").read()
b = open(sys.argv[2], "rb").read()
assert len(a) == len(b), "strip changed size"
assert b[:2] == b"BM", "strip broke BMP signature"
assert struct.unpack("<I", b[2:6])[0] == len(b), "strip broke BMP size field"
PY
    check_rc "stego strip keeps BMP valid and same size" 0 $?

    cp "$TMP/carrier.wav" "$TMP/stego.wav"
    bm "$TMP/stego.wav" --inject --stego --passphrase-file "$TMP/stego-pass.txt" --msg "hidden in audio" >/dev/null
    check_rc "stego WAV inject succeeds" 0 $?
    out=$(BYTEMARK_PASSPHRASE='stegopass' bm "$TMP/stego.wav" --get message --stego)
    check_eq "stego WAV env-passphrase get" "hidden in audio" "$out"
    python3 - "$TMP/carrier.wav" "$TMP/stego.wav" <<'PY'
import sys, wave
a = open(sys.argv[1], "rb").read()
b = open(sys.argv[2], "rb").read()
assert len(a) == len(b), "size changed"
with wave.open(sys.argv[2]) as f:
    assert f.getnframes() == 60000
PY
    check_rc "stego WAV size unchanged and still playable" 0 $?

    cp "$TMP/carrier.bmp" "$TMP/stego-tiny.bmp"
    python3 - "$TMP/stego-tiny.bmp" <<'PY'
import sys
p = sys.argv[1]
d = open(p, "rb").read()
open(p, "wb").write(d[:54 + 1000])
PY
    cp "$TMP/stego-tiny.bmp" "$TMP/stego-tiny-before.bmp"
    bm "$TMP/stego-tiny.bmp" --inject --stego --passphrase-file "$TMP/stego-pass.txt" --msg "too long for this carrier" --meta "data=$(python3 -c 'print("x" * 2000)')" >/dev/null 2>&1
    check_rc "stego capacity overflow rejected" 1 $?
    cmp -s "$TMP/stego-tiny.bmp" "$TMP/stego-tiny-before.bmp" && ok "capacity overflow leaves file untouched" || bad "capacity overflow leaves file untouched"

    cp "$TMP/base.png" "$TMP/stego.png"
    bm "$TMP/stego.png" --inject --stego --passphrase-file "$TMP/stego-pass.txt" --msg x >/dev/null 2>&1
    check_rc "stego PNG carrier rejected" 1 $?
    (unset BYTEMARK_PASSPHRASE; bm "$TMP/carrier.wav" --inject --stego --msg x >/dev/null 2>&1)
    check_rc "stego without passphrase rejected" 1 $?
    bm "$TMP/carrier.wav" --inject --stego --encrypt --passphrase-file "$TMP/stego-pass.txt" --msg x >/dev/null 2>&1
    check_rc "stego with --encrypt rejected as redundant" 1 $?
    bm "$TMP/carrier.wav" --inject --stego --sign --passphrase-file "$TMP/stego-pass.txt" --msg x >/dev/null 2>&1
    check_rc "stego with --sign rejected" 1 $?
    cp "$TMP/carrier.bmp" "$TMP/stego-trailer.bmp"
    bm "$TMP/stego-trailer.bmp" --inject --msg "normal trailer" >/dev/null
    bm "$TMP/stego-trailer.bmp" --inject --stego --passphrase-file "$TMP/stego-pass.txt" --msg x >/dev/null 2>&1
    check_rc "stego over existing trailer rejected" 1 $?
    cp "$TMP/carrier.wav" "$TMP/stego-dry.wav"
    out=$(bm "$TMP/stego-dry.wav" --inject --stego --passphrase-file "$TMP/stego-pass.txt" --msg dry --dry-run)
    check_contains "stego dry-run reports unchanged size" "$out" "file size unchanged"
    cmp -s "$TMP/stego-dry.wav" "$TMP/carrier.wav" && ok "stego dry-run leaves file untouched" || bad "stego dry-run leaves file untouched"
else
    ok "P4 tests skipped (cplus without AES-GCM support, needs >= 1.7.2)"
fi

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
