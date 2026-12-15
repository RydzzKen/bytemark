#!/usr/bin/env bash
# Tes regresi ByteMark. Jalankan: bash tests/run.sh
# Membutuhkan cplus (>= 1.6.1) di PATH dan python3 untuk menyusun trailer uji.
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

check_eq() { # nama, diharapkan, aktual
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (diharapkan [$2], dapat [$3])"; fi
}
check_rc() { # nama, diharapkan, aktual
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (diharapkan rc=$2, dapat rc=$3)"; fi
}

# Fixture PNG kecil dengan byte NUL supaya jalur biner ikut teruji.
python3 - "$TMP/base.png" <<'PY'
import struct, sys, zlib
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
w = h = 2
raw = b"\x00\x00\x00\x00\x00\xff\xff\xff\x00\xff\x00\x00"
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
open(sys.argv[1], "wb").write(png)
PY

echo "== obfuscated roundtrip"
cp "$TMP/base.png" "$TMP/a.png"
out=$(bm "$TMP/a.png" --inject --msg "halo dunia" --meta "k=v" --meta "n=2") && \
    ok "inject obfuscated" || bad "inject obfuscated"
out=$(bm "$TMP/a.png" --read-meta)
case "$out" in
    *"k : v"*"halo dunia"*) ok "read-meta memuat pesan & metadata" ;;
    *) bad "read-meta memuat pesan & metadata" ;;
esac
out=$(bm "$TMP/a.png" --search dunia)
case "$out" in
    *"[Pesan baris 1] halo dunia"*) ok "search pesan" ;;
    *) bad "search pesan" ;;
esac
# Update harus mempertahankan metadata lama dan mengganti pesan.
bm "$TMP/a.png" --inject --msg "pesan baru" >/dev/null
out=$(bm "$TMP/a.png" --read-meta)
case "$out" in
    *"k : v"*"n : 2"*"pesan baru"*) ok "update mempertahankan metadata" ;;
    *) bad "update mempertahankan metadata" ;;
esac
bm "$TMP/a.png" --strip-meta >/dev/null
cmp -s "$TMP/a.png" "$TMP/base.png" && ok "strip mengembalikan byte asli" || bad "strip mengembalikan byte asli"
if ls "$TMP" | grep -q 'cplus-tmp'; then bad "tidak ada file sementara tertinggal"; else ok "tidak ada file sementara tertinggal"; fi

echo "== raw mode"
cp "$TMP/base.png" "$TMP/raw.bin"
bm "$TMP/raw.bin" --inject --raw --msg "polos" --meta "x=1" >/dev/null
out=$(bm "$TMP/raw.bin" --read-meta)
case "$out" in
    *"Raw (polos)"*"polos"*) ok "raw readable" ;;
    *) bad "raw readable" ;;
esac
bm "$TMP/raw.bin" --strip-meta >/dev/null
cmp -s "$TMP/raw.bin" "$TMP/base.png" && ok "raw strip bersih" || bad "raw strip bersih"

echo "== trailer JSON cacat"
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
for body in '[]' '{"meta":[]}' '{"message":5}' '{"updated_at":[]}'; do
    cp "$TMP/base.png" "$TMP/craft.bin"
    craft "$TMP/craft.bin" "$body"
    bm "$TMP/craft.bin" --read-meta >/dev/null 2>&1
    check_rc "trailer $body ditolak" 1 $?
    bm "$TMP/craft.bin" --strip-meta >/dev/null 2>&1
    cmp -s "$TMP/craft.bin" "$TMP/base.png" && ok "strip trailer $body" || bad "strip trailer $body"
done

echo "== trailer rusak"
cp "$TMP/base.png" "$TMP/corrupt.bin"
python3 - "$TMP/corrupt.bin" <<'PY'
import sys
p = sys.argv[1]
base = open(p, "rb").read()
body = b"A" * 16
open(p, "wb").write(base + body + b"bytemark_OBF_V2:00000016")
PY
bm "$TMP/corrupt.bin" --read-meta >/dev/null 2>&1
check_rc "obfuscated checksum rusak ditolak" 1 $?
bm "$TMP/corrupt.bin" --strip-meta >/dev/null
cmp -s "$TMP/corrupt.bin" "$TMP/base.png" && ok "strip trailer rusak" || bad "strip trailer rusak"

cp "$TMP/base.png" "$TMP/badlen.bin"
printf 'bytemark_RAW_V2:99999999' >> "$TMP/badlen.bin"
bm "$TMP/badlen.bin" --read-meta >/dev/null 2>&1
check_rc "panjang trailer tidak valid ditolak" 1 $?
bm "$TMP/badlen.bin" --strip-meta >/dev/null 2>&1
check_rc "strip menolak panjang tidak valid" 1 $?

echo "== format container berisiko"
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
    check_rc "guard $name" 1 $?
    bm "$f" --inject --msg x --force >/dev/null
    out=$(bm "$f" --read-meta)
    case "$out" in *"[Pesan]"*"x"*) ok "force inject $name" ;; *) bad "force inject $name" ;; esac
    bm "$f" --strip-meta >/dev/null
    cmp -s "$f" "$f.orig" && ok "force roundtrip $name" || bad "force roundtrip $name"
done

echo "== kompatibilitas V2 lama"
cp "$TMP/base.png" "$TMP/legacy.bin"
python3 - "$TMP/legacy.bin" <<'PY'
# Meniru algoritma ByteMark V2 sebelum refactor (loop XOR bit manual).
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
case "$out" in
    *"lama : ya"*"legacy"*) ok "trailer V2 lama terbaca" ;;
    *) bad "trailer V2 lama terbaca" ;;
esac

echo "== biner NUL"
python3 - "$TMP/nul.bin" <<'PY'
import sys
open(sys.argv[1], "wb").write(b"A\x00B\x00C" * 1000)
PY
bm "$TMP/nul.bin" --inject --msg "nul" >/dev/null
bm "$TMP/nul.bin" --read-meta | grep -q "nul" && ok "inject pada konten NUL" || bad "inject pada konten NUL"
bm "$TMP/nul.bin" --strip-meta >/dev/null
python3 - "$TMP/nul.bin" <<'PY'
import sys
sys.exit(0 if open(sys.argv[1], "rb").read() == b"A\x00B\x00C" * 1000 else 1)
PY
check_rc "konten NUL utuh setelah strip" 0 $?

echo
echo "$PASS lulus, $FAIL gagal"
[ "$FAIL" -eq 0 ]
