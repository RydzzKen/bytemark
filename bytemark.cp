#!/usr/bin/env cplus
import "fs"
import "shell"
import "process"
import "json"
import "text"
import "datetime"
import "crypto"

let MAGIC_OBF = "bytemark_OBF_V2:"
let MAGIC_RAW = "bytemark_RAW_V2:"
let FOOTER_LEN = 24   # 16 byte MAGIC + 8 digit panjang payload
let OBF_PEPPER = "bytemark::cplus-1.5.4::shield"
let MAX_ATOMIC_BYTES = 64 * 1024 * 1024
let MAX_PACKET_BYTES = 68 * 1024 * 1024
let _trailer_error = ""
let force_mode = false

fn usage() {
  print("ByteMark :: V1.1.0")
  print("Pemakaian:")
  print("  1. Hex/Text Viewer:")
  print("     bytemark <file> [--tool <xxd|hexdump|cat>] [--head N | --tail N]")
  print("")
  print("  2. Sisipkan Metadata / Pesan (Default: Obfuscated):")
  print("     bytemark <file> --inject [--msg \"teks\"] [--msg-file file.txt] [--meta \"k=v\"] [--raw] [--force]")
  print("")
  print("  3. Baca, Cari, atau Hapus Metadata / Pesan:")
  print("     bytemark <file> --read-meta")
  print("     bytemark <file> --search <kata_kunci>")
  print("     bytemark <file> --strip-meta")
  print("")
  print("Catatan: --force diperlukan untuk menempelkan trailer ke format container")
  print("         (ZIP, gzip, xz, 7z, rar) yang bisa rusak karena data tambahan.")
}

fn quote_sh(s) {
  let out = "'"
  for ch in s {
    if ch == "'" {
      out += "'\\''"
    } else {
      out += ch
    }
  }
  return out + "'"
}

fn pad8(n) {
  return text.pad_left(str(n), 8, "0")
}

# Stream XOR berbasis blok SHA-256 (32 byte per blok). crypto.xor bekerja
# pada byte string dengan panjang eksplisit, jadi hasil yang mengandung NUL
# tetap aman dan tidak perlu loop bit manual.
fn xor_stream(data, salt) {
  let total = len(data)
  let out = ""
  let counter = 0
  let offset = 0

  while offset < total {
    let key_hex = crypto.sha256("${OBF_PEPPER}:${salt}:${counter}")
    let key_bytes = crypto.hex_decode(key_hex)
    let block_len = 32
    if total - offset < 32 {
      block_len = total - offset
    }
    out += crypto.xor(substr(data, offset, block_len), key_bytes)
    offset += block_len
    counter += 1
  }
  return out
}

fn _is_digits8(s) {
  if len(s) != 8 {
    return false
  }
  for ch in s {
    let c = ord(ch)
    if c < 48 or c > 57 {
      return false
    }
  }
  return true
}

fn _trailer_message(code) {
  if code == "not_found" {
    return "tidak ada trailer ByteMark"
  } else if code == "invalid_length" {
    return "footer trailer rusak (panjang payload tidak valid)"
  } else if code == "corrupt" {
    return "payload trailer rusak atau checksum tidak cocok"
  } else if code == "invalid_shape" {
    return "struktur JSON trailer tidak sesuai"
  } else if code == "too_large" {
    return "payload trailer melebihi batas baca 64 MiB"
  } else if code == "ok" {
    return "ok"
  }
  return "trailer tidak bisa dibaca (${code})"
}

fn _validate_payload(d) {
  if type(d) != "dictionary" {
    return "payload bukan object JSON (ditemukan ${type(d)})"
  }
  if d["meta"] != nil and type(d["meta"]) != "dictionary" {
    return "field 'meta' bukan object"
  }
  if d["message"] != nil and type(d["message"]) != "string" {
    return "field 'message' bukan string"
  }
  if d["updated_at"] != nil and type(d["updated_at"]) != "string" {
    return "field 'updated_at' bukan string"
  }
  return nil
}

fn _detect_format(filepath) {
  let head = fs.read_range(filepath, 0, 16)
  let is_zip = text.starts_with(head, crypto.hex_decode("504b0304"))
  is_zip = is_zip or text.starts_with(head, crypto.hex_decode("504b0506"))
  is_zip = is_zip or text.starts_with(head, crypto.hex_decode("504b0708"))
  if is_zip {
    return "zip"
  }
  if text.starts_with(head, crypto.hex_decode("1f8b")) {
    return "gzip"
  }
  if text.starts_with(head, crypto.hex_decode("425a68")) {
    return "bzip2"
  }
  if text.starts_with(head, crypto.hex_decode("fd377a585a00")) {
    return "xz"
  }
  if text.starts_with(head, crypto.hex_decode("377abcaf271c")) {
    return "7z"
  }
  if text.starts_with(head, crypto.hex_decode("526172211a07")) {
    return "rar"
  }
  if text.starts_with(head, crypto.hex_decode("25504446")) {
    return "pdf"
  }
  if text.starts_with(head, crypto.hex_decode("89504e470d0a1a0a")) {
    return "png"
  }
  if text.starts_with(head, crypto.hex_decode("ffd8ff")) {
    return "jpeg"
  }
  if text.starts_with(head, crypto.hex_decode("47494638")) {
    return "gif"
  }
  if text.starts_with(head, crypto.hex_decode("7f454c46")) {
    return "elf"
  }
  return ""
}

fn _format_label(fmt) {
  if fmt == "zip" { return "ZIP (ZIP/DOCX/XLSX/EPUB/JAR)" }
  if fmt == "gzip" { return "gzip" }
  if fmt == "bzip2" { return "bzip2" }
  if fmt == "xz" { return "xz" }
  if fmt == "7z" { return "7z" }
  if fmt == "rar" { return "RAR" }
  if fmt == "pdf" { return "PDF" }
  if fmt == "png" { return "PNG" }
  if fmt == "jpeg" { return "JPEG" }
  if fmt == "gif" { return "GIF" }
  if fmt == "elf" { return "ELF" }
  return "tidak dikenal"
}

fn _is_risky_format(fmt) {
  if fmt == "zip" or fmt == "gzip" or fmt == "bzip2" {
    return true
  }
  return fmt == "xz" or fmt == "7z" or fmt == "rar"
}

fn obfuscate_payload(plain_json) {
  let salt = crypto.random_bytes(8)
  let cipher = xor_stream(plain_json, salt)
  let checksum = substr(crypto.sha256(salt + plain_json), 0, 16)
  return crypto.base64_encode(salt + checksum + cipher)
}

fn deobfuscate_payload(encoded) {
  let raw = crypto.base64_decode(encoded)
  # Minimal 8 byte salt + 16 byte checksum = 24 byte
  if raw == nil or len(raw) < 24 {
    return nil
  }

  let salt = substr(raw, 0, 8)
  let checksum = substr(raw, 8, 16)
  let cipher = substr(raw, 24, len(raw) - 24)
  let plain = xor_stream(cipher, salt)

  let expected_checksum = substr(crypto.sha256(salt + plain), 0, 16)
  if not crypto.timing_safe_equal(checksum, expected_checksum) {
    return nil
  }
  return plain
}

# Ekstrak trailer bytemark_OBF_V2 atau bytemark_RAW_V2 dari ekor file
fn extract_trailer(filepath) {
  _trailer_error = ""
  let total_size = fs.size(filepath)
  if total_size == nil or total_size < FOOTER_LEN {
    _trailer_error = "not_found"
    return nil
  }

  let footer = fs.read_range(filepath, total_size - FOOTER_LEN, FOOTER_LEN)
  let is_obf = text.starts_with(footer, MAGIC_OBF)
  let is_raw = text.starts_with(footer, MAGIC_RAW)

  if not is_obf and not is_raw {
    _trailer_error = "not_found"
    return nil
  }

  let len_str = substr(footer, 16, 8)
  if not _is_digits8(len_str) {
    _trailer_error = "invalid_length"
    return nil
  }
  let payload_len = int(len_str)
  if payload_len == nil or payload_len < 0 or payload_len > total_size - FOOTER_LEN {
    _trailer_error = "invalid_length"
    return nil
  }

  let offset = total_size - FOOTER_LEN - payload_len
  let info = {
    "data": nil,
    "offset": offset,
    "total_trailer_bytes": FOOTER_LEN + payload_len,
    "obfuscated": is_obf
  }

  if payload_len > MAX_ATOMIC_BYTES {
    _trailer_error = "too_large"
    info["error"] = "too_large"
    info["detail"] = "payload ${payload_len} byte melebihi batas baca 64 MiB"
    return info
  }

  let stored_payload = fs.read_range(filepath, offset, payload_len)
  let raw_json = stored_payload

  if is_obf {
    raw_json = deobfuscate_payload(stored_payload)
    if raw_json == nil {
      _trailer_error = "corrupt"
      info["error"] = "corrupt"
      info["detail"] = "checksum atau encoding payload tidak cocok"
      return info
    }
  }

  let parsed = nil
  try {
    parsed = json.parse(raw_json)
  } catch e {
    _trailer_error = "corrupt"
    info["error"] = "corrupt"
    info["detail"] = "JSON tidak bisa diparse"
    return info
  }

  let shape_error = _validate_payload(parsed)
  if shape_error != nil {
    _trailer_error = "invalid_shape"
    info["error"] = "invalid_shape"
    info["detail"] = shape_error
    return info
  }

  info["data"] = parsed
  _trailer_error = "ok"
  return info
}

fn cmd_inject(filepath, msg, meta_pairs, raw_mode) {
  if msg == nil and len(meta_pairs) == 0 {
    process.write_err("Error: isi minimal --msg, --msg-file, atau --meta saat memakai --inject\n")
    exit(1)
  }

  let fmt = _detect_format(filepath)
  if _is_risky_format(fmt) and not force_mode {
    process.write_err("Error: '${filepath}' terdeteksi sebagai ${_format_label(fmt)}.\n")
    process.write_err("       Menempelkan trailer dapat merusak struktur container.\n")
    process.write_err("       Gunakan --force kalau tetap ingin menempelkan metadata.\n")
    exit(1)
  } else if fmt == "pdf" {
    process.write_err("Peringatan: PDF terdeteksi; sebagian validator tidak suka data tambahan setelah EOF.\n")
  }

  let existing = extract_trailer(filepath)
  let scan_error = _trailer_error
  if existing == nil and scan_error != "not_found" and not force_mode {
    process.write_err("Error: trailer lama tidak bisa dibaca: ${_trailer_message(scan_error)}\n")
    process.write_err("       Jalankan --strip-meta atau --force.\n")
    exit(1)
  }

  let meta_dict = {}
  let final_msg = ""
  let replace_offset = nil

  if existing != nil {
    replace_offset = existing["offset"]
    if existing["error"] != nil {
      process.write_err("Peringatan: trailer lama rusak (${_trailer_message(existing["error"])}); akan diganti.\n")
    } else {
      let old = existing["data"]
      if old["meta"] != nil {
        meta_dict = old["meta"]
      }
      if old["message"] != nil {
        final_msg = old["message"]
      }
    }
  }

  if msg != nil {
    final_msg = msg
  }

  for pair in meta_pairs {
    let idx = text.index_of(pair, "=")
    if idx <= 0 {
      process.write_err("Error: format --meta harus key=value, bukan '${pair}'\n")
      exit(1)
    }
    let k = text.trim(substr(pair, 0, idx))
    let v = substr(pair, idx + 1, len(pair) - idx - 1)
    meta_dict[k] = v
  }

  let payload_obj = {
    "updated_at": datetime.now(),
    "meta": meta_dict,
    "message": final_msg
  }

  let plain_json = json.stringify(payload_obj)
  let body = ""
  let magic = ""
  let label = ""

  if raw_mode {
    body = plain_json
    magic = MAGIC_RAW
    label = "RAW / Plain JSON"
  } else {
    body = obfuscate_payload(plain_json)
    magic = MAGIC_OBF
    label = "Obfuscated"
  }

  let trailer = body + magic + pad8(len(body))
  let total_size = fs.size(filepath)
  let prefix_len = replace_offset
  if prefix_len == nil {
    prefix_len = total_size
  }
  let atomic_ok = prefix_len <= MAX_ATOMIC_BYTES
  atomic_ok = atomic_ok and (prefix_len + len(trailer)) <= MAX_PACKET_BYTES

  if atomic_ok {
    let clean_bytes = fs.read_range(filepath, 0, prefix_len)
    fs.write_atomic(filepath, clean_bytes + trailer)
  } else {
    if replace_offset != nil {
      fs.truncate(filepath, replace_offset)
    }
    fs.append(filepath, trailer)
    process.write_err("Peringatan: file > 64 MiB; metadata ditulis tanpa atomic replace.\n")
  }

  if replace_offset != nil {
    print("✓ Metadata & pesan diperbarui di '${filepath}' [${label}, +${len(trailer)} byte].")
  } else {
    print("✓ Metadata & pesan disisipkan ke '${filepath}' [${label}, +${len(trailer)} byte].")
  }
}

fn cmd_read_meta(filepath) {
  let info = extract_trailer(filepath)
  if info == nil {
    if _trailer_error == "not_found" {
      print("Tidak ditemukan metadata/pesan bytemark di '${filepath}'.")
      return
    }
    process.write_err("Error: ${_trailer_message(_trailer_error)} di '${filepath}'.\n")
    process.write_err("       Jalankan --strip-meta untuk membersihkan trailer yang rusak.\n")
    exit(1)
  }

  if info["error"] != nil {
    print("=== METADATA & PESAN (${filepath}) ===")
    print("Status        : RUSAK")
    print("Detail        : ${info["detail"] or _trailer_message(info["error"])}")
    print("Offset byte   : ${info["offset"]} (ukuran trailer: ${info["total_trailer_bytes"]} byte)")
    print("")
    print("Trailer ditemukan tetapi tidak bisa dibaca dengan aman.")
    print("Jalankan: bytemark '${filepath}' --strip-meta")
    exit(1)
  }

  let d = info["data"]
  let updated = d["updated_at"] or ""
  let m = d["meta"] or {}
  let msg = d["message"] or ""
  let mode_str = info["obfuscated"] and "Obfuscated (bukan enkripsi)" or "Raw (polos)"
  print("=== METADATA & PESAN (${filepath}) ===")
  print("Mode simpan   : ${mode_str}")
  print("Disimpan pada : ${updated}")
  print("Offset byte   : ${info["offset"]} (ukuran trailer: ${info["total_trailer_bytes"]} byte)")
  print("")

  let m_keys = keys(m)
  if len(m_keys) > 0 {
    print("[Metadata]")
    for k in m_keys {
      print("  ${k} : ${m[k]}")
    }
    print("")
  }

  if msg != "" {
    print("[Pesan]")
    print(msg)
  }
}

fn cmd_search(filepath, query) {
  let info = extract_trailer(filepath)
  if info == nil {
    print("File '${filepath}' tidak memiliki metadata/pesan bytemark: ${_trailer_message(_trailer_error)}.")
    exit(1)
  }
  if info["error"] != nil {
    process.write_err("Error: trailer ByteMark di '${filepath}' rusak: ${info["detail"] or _trailer_message(info["error"])}.\n")
    process.write_err("       Jalankan --strip-meta lalu inject ulang.\n")
    exit(1)
  }

  let d = info["data"]
  let found = false
  print("Hasil pencarian '${query}' di '${filepath}':")

  let m = d["meta"] or {}
  for k in keys(m) {
    let val = str(m[k])
    if text.contains(k, query) or text.contains(val, query) {
      print("  [Meta] ${k} = ${val}")
      found = true
    }
  }

  let msg = d["message"] or ""
  if msg != "" {
    let lines = text.split(msg, "\n")
    let line_no = 1
    for line in lines {
      if text.contains(line, query) {
        print("  [Pesan baris ${line_no}] ${line}")
        found = true
      }
      line_no += 1
    }
  }

  if not found {
    print("  (Tidak ada yang cocok)")
  }
}

fn cmd_strip_meta(filepath) {
  let info = extract_trailer(filepath)
  if info == nil {
    if _trailer_error == "not_found" {
      print("Tidak ada trailer bytemark yang perlu dihapus di '${filepath}'.")
      return
    }
    process.write_err("Error: ${_trailer_message(_trailer_error)} di '${filepath}'.\n")
    process.write_err("       Batas trailer tidak bisa ditentukan, jadi tidak ada yang dipotong.\n")
    exit(1)
  }
  fs.truncate(filepath, info["offset"])
  print("✓ Trailer metadata dihapus (-${info["total_trailer_bytes"]} byte). Ukuran file kembali bersih.")
}

# --- Parsing Argumen CLI ---
if argc() < 1 {
  usage()
  exit(1)
}

let filepath = nil
let action = "view"
let tool = "cat"
let mode = nil
let count = nil
let raw_mode = false

let msg_input = nil
let msg_file = nil
let meta_list = []
let search_query = nil

let i = 0
while i < argc() {
  let a = arg(i)

  if a == "-h" or a == "--help" {
    usage()
    exit(0)
  } else if a == "--inject" {
    action = "inject"
    i += 1
  } else if a == "--raw" {
    raw_mode = true
    i += 1
  } else if a == "--force" {
    force_mode = true
    i += 1
  } else if a == "--read-meta" {
    action = "read"
    i += 1
  } else if a == "--strip-meta" {
    action = "strip"
    i += 1
  } else if a == "--search" {
    action = "search"
    search_query = arg(i + 1)
    if search_query == nil or search_query == "" {
      process.write_err("Error: --search butuh kata kunci pencarian\n")
      exit(1)
    }
    i += 2
  } else if a == "--msg" {
    msg_input = arg(i + 1)
    if msg_input == nil {
      process.write_err("Error: --msg butuh teks pesan\n")
      exit(1)
    }
    i += 2
  } else if a == "--msg-file" {
    msg_file = arg(i + 1)
    if msg_file == nil {
      process.write_err("Error: --msg-file butuh path file\n")
      exit(1)
    }
    i += 2
  } else if a == "--meta" {
    let kv = arg(i + 1)
    if kv == nil {
      process.write_err("Error: --meta butuh pasangan key=value\n")
      exit(1)
    }
    push(meta_list, kv)
    i += 2
  } else if a == "--tool" {
    let val = arg(i + 1)
    if val != "xxd" and val != "hexdump" and val != "cat" {
      process.write_err("Error: tool '${val}' tidak didukung. Pilih: xxd, hexdump, atau cat\n")
      exit(1)
    }
    tool = val
    i += 2
  } else if a == "--tail" or a == "--head" {
    if mode != nil {
      process.write_err("Error: pilih salah satu aja ya, --head atau --tail\n")
      exit(1)
    }
    let val = arg(i + 1)
    let n = int(val)
    if val == nil or n == nil or n < 1 {
      process.write_err("Error: ${a} butuh angka bulat positif (>= 1)\n")
      exit(1)
    }
    mode = substr(a, 2, len(a) - 2)
    count = n
    i += 2
  } else {
    if filepath != nil {
      process.write_err("Error: argumen tak dikenal atau file ganda '${a}'\n")
      exit(1)
    }
    filepath = a
    i += 1
  }
}

if filepath == nil {
  process.write_err("Error: nama file target belum diisi!\n")
  usage()
  exit(1)
}

if not fs.exists(filepath) or not fs.is_file(filepath) {
  process.write_err("Error: file '${filepath}' tidak ditemukan atau bukan file biasa\n")
  exit(1)
}

if action == "inject" {
  let final_msg = msg_input
  if msg_file != nil {
    if not fs.exists(msg_file) or not fs.is_file(msg_file) {
      process.write_err("Error: file pesan '${msg_file}' tidak ditemukan\n")
      exit(1)
    }
    final_msg = fs.read(msg_file)
  }
  cmd_inject(filepath, final_msg, meta_list, raw_mode)

} else if action == "read" {
  cmd_read_meta(filepath)

} else if action == "search" {
  cmd_search(filepath, search_query)

} else if action == "strip" {
  cmd_strip_meta(filepath)

} else {
  if shell.which(tool) == nil {
    process.write_err("Error: perintah '${tool}' belum terpasang di sistem kamu\n")
    exit(1)
  }
  if mode != nil and shell.which(mode) == nil {
    process.write_err("Error: perintah '${mode}' belum terpasang di sistem kamu\n")
    exit(1)
  }

  let safe_file = quote_sh(filepath)
  let cmd = tool == "hexdump" and "hexdump -C ${safe_file}" or "${tool} ${safe_file}"
  if mode != nil {
    cmd += " | ${mode} -n ${count}"
  }

  let res = shell.run(cmd)
  if not res.ok {
    process.write_err(res.err)
    exit(res.status)
  }
  process.write(res.out)
}

