#!/usr/bin/env cplus
# ByteMark: embed metadata and a message in any file without changing its
# original bytes. The payload is appended as a self-describing trailer:
#
#   <payload><bytemark_OBF_V2:><8-digit payload length>
#   <payload><bytemark_RAW_V2:><8-digit payload length>
#
# The default (obfuscated) payload uses a SHA-256 based XOR stream plus a
# checksum. That is obfuscation only, not encryption. Raw payloads are plain
# JSON carrying a "_checksum" field; legacy raw payloads without that
# field are still readable. Trailer V2 files written by older ByteMark
# versions remain readable, and older versions can still read new raw
# payloads because the checksum lives inside the JSON object.
#
# Requires C+ >= 1.6.1 (crypto.xor, fs.truncate, fs.write_atomic). Optional
# core helpers (process.getenv, process.is_tty, fs.utime) are used when
# present and fall back gracefully on older cores.

import "fs"
import "shell"
import "process"
import "json"
import "text"
import "datetime"
import "crypto"
import "regex"
import "compression_native"

let VERSION_STR = "1.2.0"
let MAGIC_OBF = "bytemark_OBF_V2:"
let MAGIC_RAW = "bytemark_RAW_V2:"
let FOOTER_LEN = 24   # 16-byte magic + 8-digit payload length
let OBF_PEPPER = "bytemark::cplus-1.5.4::shield"
let MAX_ATOMIC_BYTES = 64 * 1024 * 1024
let MAX_PACKET_BYTES = 68 * 1024 * 1024
let MAX_BODY_BYTES = 99999999
let ESC = chr(27) + "["

let _trailer_error = ""
let _build_error = ""
let _search_error = ""
let force_mode = false

# Global option state, set by the argument parser at the bottom of the file.
let opt_quiet = false
let opt_json = false
let opt_color = "auto"
let use_color_out = false
let use_color_err = false
let opt_backup = false
let opt_dry_run = false
let opt_output = nil
let opt_preserve_times = true
let opt_case_sensitive = false
let opt_regex = false
let opt_recursive = false
let opt_sidecar = false
let opt_sidecar_path = nil

let _env_inited = false
let _env_no_color = nil
let _env_force_color = nil
let _env_term = nil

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

fn _is_hex16(s) {
  if len(s) != 16 {
    return false
  }
  for ch in s {
    let c = ord(ch)
    let ok = (c >= 48 and c <= 57) or (c >= 97 and c <= 102) or (c >= 65 and c <= 70)
    if not ok {
      return false
    }
  }
  return true
}

# ---- color / terminal -----------------------------------------------------

fn _paint(code, s) {
  if not use_color_out {
    return s
  }
  return ESC + code + "m" + s + ESC + "0m"
}

fn _paint_err(code, s) {
  if not use_color_err {
    return s
  }
  return ESC + code + "m" + s + ESC + "0m"
}

fn _say(s) {
  if not opt_quiet {
    print(s)
  }
}

fn _warn(s) {
  process.write_err(_paint_err("33", "Warning:") + " " + s + "\n")
}

fn _fail(s) {
  process.write_err(_paint_err("31;1", "Error:") + " " + s + "\n")
}

fn _getenv(name) {
  try {
    return process.getenv(name)
  } catch e {
  }
  try {
    let res = shell.run("printenv " + name)
    if res != nil and res["ok"] == true {
      let o = res["out"]
      while len(o) > 0 and substr(o, len(o) - 1, 1) == "\n" {
        o = substr(o, 0, len(o) - 1)
      }
      return o
    }
  } catch e2 {
  }
  return nil
}

fn _is_tty_fd(fd) {
  try {
    return process.is_tty(fd)
  } catch e {
  }
  let dev = "/dev/stdout"
  if fd == 2 {
    dev = "/dev/stderr"
  }
  let st = fs.stat(dev)
  if st == nil {
    return false
  }
  return st["mode"] / 4096 == 2
}

fn _init_color() {
  if not _env_inited {
    _env_no_color = _getenv("NO_COLOR")
    _env_force_color = _getenv("FORCE_COLOR")
    _env_term = _getenv("TERM")
    _env_inited = true
  }
  let out_c = false
  let err_c = false
  if opt_color == "always" {
    out_c = true
    err_c = true
  } else if opt_color == "never" {
    out_c = false
    err_c = false
  } else {
    let no_col = _env_no_color != nil and _env_no_color != ""
    let force = _env_force_color != nil and _env_force_color != ""
    let dumb = _env_term == "dumb"
    if no_col {
      out_c = false
      err_c = false
    } else if force {
      out_c = true
      err_c = true
    } else if dumb {
      out_c = false
      err_c = false
    } else {
      out_c = _is_tty_fd(1)
      err_c = _is_tty_fd(2)
    }
  }
  if opt_json {
    out_c = false
  }
  use_color_out = out_c
  use_color_err = err_c
}

# ---- small string / path helpers ------------------------------------------

fn _lower_ascii(s) {
  let out = ""
  for ch in s {
    let c = ord(ch)
    if c >= 65 and c <= 90 {
      out += chr(c + 32)
    } else {
      out += ch
    }
  }
  return out
}

fn _contains_nul(s) {
  for ch in s {
    if ord(ch) == 0 {
      return true
    }
  }
  return false
}

# -1 / 0 / 1 byte-wise comparison (C+ has no string ordering operators).
fn _cmp_str(a, b) {
  let n = len(a)
  if len(b) < n {
    n = len(b)
  }
  let i = 0
  while i < n {
    let ca = ord(substr(a, i, 1))
    let cb = ord(substr(b, i, 1))
    if ca != cb {
      if ca < cb {
        return -1
      }
      return 1
    }
    i += 1
  }
  if len(a) == len(b) {
    return 0
  }
  if len(a) < len(b) {
    return -1
  }
  return 1
}

fn _without_index(items, drop) {
  let out = []
  let i = 0
  while i < len(items) {
    if i != drop {
      push(out, items[i])
    }
    i += 1
  }
  return out
}

fn _sorted_keys(d) {
  let remaining = keys(d)
  let out = []
  while len(remaining) > 0 {
    let best = 0
    let i = 1
    while i < len(remaining) {
      if _cmp_str(str(remaining[i]), str(remaining[best])) < 0 {
        best = i
      }
      i += 1
    }
    push(out, remaining[best])
    remaining = _without_index(remaining, best)
  }
  return out
}

fn _human(n) {
  if n < 1024 {
    return str(n) + " B"
  }
  if n < 1024 * 1024 {
    let t = (n * 10) / 1024
    return str(t / 10) + "." + str(t % 10) + " KB"
  }
  if n < 1024 * 1024 * 1024 {
    let t = (n * 10) / (1024 * 1024)
    return str(t / 10) + "." + str(t % 10) + " MB"
  }
  let t = (n * 10) / (1024 * 1024 * 1024)
  return str(t / 10) + "." + str(t % 10) + " GB"
}

fn _hex_n(n, width) {
  let digits = "0123456789abcdef"
  let s = ""
  let v = n
  if v == 0 {
    s = "0"
  }
  while v > 0 {
    s = substr(digits, v % 16, 1) + s
    v = v / 16
  }
  while len(s) < width {
    s = "0" + s
  }
  return s
}

fn _basename(path) {
  let i = len(path) - 1
  while i >= 0 {
    if substr(path, i, 1) == "/" {
      return substr(path, i + 1, len(path) - i - 1)
    }
    i -= 1
  }
  return path
}

fn _dirname(path) {
  let i = len(path) - 1
  while i >= 0 {
    if substr(path, i, 1) == "/" {
      if i == 0 {
        return "/"
      }
      return substr(path, 0, i)
    }
    i -= 1
  }
  return "."
}

fn _join(dir, name) {
  if dir == "" {
    return name
  }
  if substr(dir, len(dir) - 1, 1) == "/" {
    return dir + name
  }
  return dir + "/" + name
}

fn _mkdir_p(path) {
  if path == "" or path == "." {
    return
  }
  let absolute = text.starts_with(path, "/")
  let parts = text.split(path, "/")
  let cur = absolute and "/" or "."
  for part in parts {
    if part != "" and part != "." {
      cur = _join(cur, part)
      try {
        fs.mkdir(cur)
      } catch e {
      }
    }
  }
}

fn _safe_mtime(path) {
  try {
    return fs.mtime(path)
  } catch e {
    return nil
  }
}

fn _restore_mtime(path, mtime) {
  if mtime == nil or not opt_preserve_times {
    return
  }
  try {
    fs.utime(path, mtime)
    return
  } catch e {
  }
  try {
    shell.run("touch -d @" + str(mtime) + " -- " + quote_sh(path))
  } catch e2 {
  }
}

# ---- payload crypto (V2 algorithm, unchanged for compatibility) -----------

# SHA-256 block XOR stream (32 bytes per block). crypto.xor works on
# length-aware byte strings, so NUL bytes in the result stay safe.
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

fn obfuscate_payload(plain_bytes) {
  let salt = crypto.random_bytes(8)
  let cipher = xor_stream(plain_bytes, salt)
  let checksum = substr(crypto.sha256(salt + plain_bytes), 0, 16)
  return crypto.base64_encode(salt + checksum + cipher)
}

fn deobfuscate_payload(encoded) {
  let raw = crypto.base64_decode(encoded)
  # Minimum payload: 8-byte salt + 16-byte checksum.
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

# ---- file format detection -------------------------------------------------

fn _detect_format(filepath) {
  let head = fs.read_range(filepath, 0, 16)
  if head == nil {
    return ""
  }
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
  return "unknown"
}

fn _is_risky_format(fmt) {
  if fmt == "zip" or fmt == "gzip" or fmt == "bzip2" {
    return true
  }
  return fmt == "xz" or fmt == "7z" or fmt == "rar"
}

# ---- trailer handling -------------------------------------------------------

fn _trailer_message(code) {
  if code == "not_found" {
    return "no ByteMark trailer found"
  } else if code == "invalid_length" {
    return "corrupt trailer footer (invalid payload length)"
  } else if code == "corrupt" {
    return "corrupt trailer payload or checksum mismatch"
  } else if code == "invalid_shape" {
    return "trailer JSON has an unexpected structure"
  } else if code == "too_large" {
    return "trailer payload exceeds the 64 MiB read limit"
  } else if code == "ok" {
    return "ok"
  }
  return "trailer cannot be read (${code})"
}

fn _validate_payload(d) {
  if type(d) != "dictionary" {
    return "payload is not a JSON object (found ${type(d)})"
  }
  if d["meta"] != nil and type(d["meta"]) != "dictionary" {
    return "field 'meta' is not an object"
  }
  if d["message"] != nil and type(d["message"]) != "string" {
    return "field 'message' is not a string"
  }
  if d["updated_at"] != nil and type(d["updated_at"]) != "string" {
    return "field 'updated_at' is not a string"
  }
  if d["_checksum"] != nil and type(d["_checksum"]) != "string" {
    return "field '_checksum' is not a string"
  }
  if d["attachments"] != nil {
    if type(d["attachments"]) != "array" {
      return "field 'attachments' is not an array"
    }
    for item in d["attachments"] {
      if type(item) != "dictionary" or type(item["name"]) != "string" or type(item["data"]) != "string" {
        return "field 'attachments' contains an invalid entry"
      }
      if item["size"] != nil and type(item["size"]) != "number" {
        return "field 'attachments' contains an invalid entry"
      }
    }
  }
  return nil
}

fn _corrupt_info(offset, total_bytes, obfuscated, detail) {
  return {
    "data": nil,
    "offset": offset,
    "total_trailer_bytes": total_bytes,
    "obfuscated": obfuscated,
    "compressed": false,
    "integrity": "corrupt",
    "error": "corrupt",
    "detail": detail
  }
}

# Extract a bytemark_OBF_V2 / bytemark_RAW_V2 trailer from the end of a file.
# Returns an info dictionary, or nil with _trailer_error set. Corrupt but
# locatable trailers return an info dictionary carrying "error"/"detail".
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
    "obfuscated": is_obf,
    "compressed": false,
    "integrity": "unchecked"
  }
  if payload_len > MAX_ATOMIC_BYTES {
    _trailer_error = "too_large"
    info["error"] = "too_large"
    info["integrity"] = "corrupt"
    info["detail"] = "payload of ${payload_len} bytes exceeds the 64 MiB read limit"
    return info
  }
  let stored_payload = fs.read_range(filepath, offset, payload_len)
  let raw_json = stored_payload
  if is_obf {
    raw_json = deobfuscate_payload(stored_payload)
    if raw_json == nil {
      _trailer_error = "corrupt"
      return _corrupt_info(offset, FOOTER_LEN + payload_len, true, "payload checksum or encoding does not match")
    }
    info["integrity"] = "ok"
  }
  # Raw payloads are plain JSON. Current ByteMark adds a "_checksum" field
  # (verified after parsing below); legacy raw payloads without the field
  # are accepted unchecked.
  # Obfuscated compression: zlib streams start with 0x78, JSON with '{'.
  if is_obf and len(raw_json) > 0 and ord(substr(raw_json, 0, 1)) == 120 {
    let decoded = nil
    try {
      decoded = compression_native.zlib_decompress(raw_json)
    } catch e {
      decoded = nil
    }
    if decoded == nil or len(decoded) == 0 or substr(decoded, 0, 1) != "{" {
      _trailer_error = "corrupt"
      return _corrupt_info(offset, FOOTER_LEN + payload_len, true, "compressed payload could not be decompressed")
    }
    raw_json = decoded
    info["compressed"] = true
  }
  let parsed = nil
  try {
    parsed = json.parse(raw_json)
  } catch e {
    _trailer_error = "corrupt"
    return _corrupt_info(offset, FOOTER_LEN + payload_len, is_obf, "payload is not valid JSON")
  }
  let shape_error = _validate_payload(parsed)
  if shape_error != nil {
    _trailer_error = "invalid_shape"
    let bad = _corrupt_info(offset, FOOTER_LEN + payload_len, is_obf, shape_error)
    bad["error"] = "invalid_shape"
    bad["compressed"] = info["compressed"]
    bad["integrity"] = info["integrity"]
    return bad
  }
  if is_raw and parsed["_checksum"] != nil {
    if not _is_hex16(parsed["_checksum"]) {
      _trailer_error = "corrupt"
      return _corrupt_info(offset, FOOTER_LEN + payload_len, false, "raw payload checksum is malformed")
    }
    let stripped = {}
    for k in keys(parsed) {
      if k != "_checksum" {
        stripped[k] = parsed[k]
      }
    }
    let expected_sum = substr(crypto.sha256(json.stringify(stripped)), 0, 16)
    if not crypto.timing_safe_equal(parsed["_checksum"], expected_sum) {
      _trailer_error = "corrupt"
      return _corrupt_info(offset, FOOTER_LEN + payload_len, false, "raw payload checksum mismatch")
    }
    info["integrity"] = "ok"
  }
  info["data"] = parsed
  _trailer_error = "ok"
  return info
}

# Cheap trailer locator for the hex viewer: footer only, no payload read.
fn _quick_trailer_offset(filepath) {
  let total_size = fs.size(filepath)
  if total_size == nil or total_size < FOOTER_LEN {
    return nil
  }
  let footer = fs.read_range(filepath, total_size - FOOTER_LEN, FOOTER_LEN)
  if not text.starts_with(footer, MAGIC_OBF) and not text.starts_with(footer, MAGIC_RAW) {
    return nil
  }
  let len_str = substr(footer, 16, 8)
  if not _is_digits8(len_str) {
    return nil
  }
  let payload_len = int(len_str)
  if payload_len == nil or payload_len < 0 or payload_len > total_size - FOOTER_LEN {
    return nil
  }
  return total_size - FOOTER_LEN - payload_len
}

# Encode a payload object into a full trailer string. Returns a dictionary
# {"trailer": ..., "compressed": bool} or nil with _build_error set.
fn _encode_payload(payload_obj, raw_mode, compress_flag) {
  _build_error = ""
  let plain_json = json.stringify(payload_obj)
  let data_bytes = plain_json
  let compressed = false
  if compress_flag {
    if raw_mode {
      _build_error = "--compress requires obfuscated mode (it cannot be combined with --raw)"
      return nil
    }
    let packed = nil
    try {
      packed = compression_native.zlib_compress(plain_json)
    } catch e {
      _build_error = "--compress needs a C+ built with zlib support (${e})"
      return nil
    }
    if packed == nil {
      _build_error = "payload compression failed"
      return nil
    }
    data_bytes = packed
    compressed = true
  }
  let body = ""
  let magic = ""
  if raw_mode {
    let obj2 = {
      "_checksum": substr(crypto.sha256(plain_json), 0, 16),
      "updated_at": payload_obj["updated_at"],
      "meta": payload_obj["meta"],
      "message": payload_obj["message"]
    }
    if payload_obj["attachments"] != nil {
      obj2["attachments"] = payload_obj["attachments"]
    }
    body = json.stringify(obj2)
    magic = MAGIC_RAW
  } else {
    body = obfuscate_payload(data_bytes)
    magic = MAGIC_OBF
  }
  if len(body) > MAX_BODY_BYTES {
    _build_error = "payload is too large for the trailer length field"
    return nil
  }
  return {"trailer": body + magic + pad8(len(body)), "compressed": compressed}
}

fn _resolve_sidecar_path(filepath) {
  if opt_sidecar_path != nil {
    return opt_sidecar_path
  }
  return filepath + ".bytemark.json"
}

fn _load_sidecar(path) {
  _trailer_error = ""
  if not fs.exists(path) or not fs.is_file(path) {
    _trailer_error = "not_found"
    return nil
  }
  let size = fs.size(path)
  let info = {
    "data": nil,
    "offset": 0,
    "total_trailer_bytes": size,
    "obfuscated": false,
    "compressed": false,
    "integrity": "unchecked",
    "sidecar": path
  }
  if size == nil or size > MAX_ATOMIC_BYTES {
    _trailer_error = "too_large"
    info["error"] = "too_large"
    info["integrity"] = "corrupt"
    info["detail"] = "sidecar exceeds the 64 MiB read limit"
    return info
  }
  let text_data = fs.read(path)
  let parsed = nil
  try {
    parsed = json.parse(text_data)
  } catch e {
    _trailer_error = "corrupt"
    info["error"] = "corrupt"
    info["integrity"] = "corrupt"
    info["detail"] = "sidecar is not valid JSON"
    return info
  }
  let shape_error = _validate_payload(parsed)
  if shape_error != nil {
    _trailer_error = "invalid_shape"
    info["error"] = "invalid_shape"
    info["integrity"] = "corrupt"
    info["detail"] = shape_error
    return info
  }
  info["data"] = parsed
  _trailer_error = "ok"
  return info
}

fn _load_unified(filepath) {
  if opt_sidecar {
    return _load_sidecar(_resolve_sidecar_path(filepath))
  }
  return extract_trailer(filepath)
}

fn _payload_from_data(d) {
  let meta = {}
  if d["meta"] != nil {
    meta = d["meta"]
  }
  let message = ""
  if d["message"] != nil {
    message = d["message"]
  }
  let attachments = []
  if d["attachments"] != nil {
    attachments = d["attachments"]
  }
  return {"meta": meta, "message": message, "attachments": attachments}
}

fn _empty_payload() {
  return {"meta": {}, "message": "", "attachments": []}
}

fn _contains_str(items, needle) {
  for item in items {
    if item == needle {
      return true
    }
  }
  return false
}

fn _meta_without(meta, remove_keys) {
  let out = {}
  for k in keys(meta) {
    if not _contains_str(remove_keys, k) {
      out[k] = meta[k]
    }
  }
  return out
}

# Apply message/meta/attachment edits to a normalized payload in place.
# Returns true on success; on failure returns false with _build_error set.
fn _apply_edits(payload, msg_input, meta_pairs, attach_paths, remove_keys, clear_msg, clear_meta, clear_attach) {
  _build_error = ""
  if clear_meta {
    payload["meta"] = {}
  }
  if clear_attach {
    payload["attachments"] = []
  }
  if len(remove_keys) > 0 {
    payload["meta"] = _meta_without(payload["meta"], remove_keys)
  }
  if clear_msg {
    payload["message"] = ""
  }
  if msg_input != nil {
    payload["message"] = msg_input
  }
  for pair in meta_pairs {
    let idx = text.index_of(pair, "=")
    if idx <= 0 {
      _build_error = "--meta must use key=value format, not '" + pair + "'"
      return false
    }
    let k = text.trim(substr(pair, 0, idx))
    if k == "" {
      _build_error = "--meta must use key=value format, not '" + pair + "'"
      return false
    }
    let v = substr(pair, idx + 1, len(pair) - idx - 1)
    payload["meta"][k] = v
  }
  for path in attach_paths {
    if not fs.exists(path) or not fs.is_file(path) {
      _build_error = "attachment file '" + path + "' not found"
      return false
    }
    let data = fs.read(path)
    if data == nil {
      _build_error = "attachment file '" + path + "' could not be read"
      return false
    }
    let name = _basename(path)
    if name == "" {
      name = "attachment"
    }
    let entry = {"name": name, "size": len(data), "data": crypto.base64_encode(data)}
    let replaced = false
    let i = 0
    while i < len(payload["attachments"]) {
      if payload["attachments"][i]["name"] == name {
        payload["attachments"][i] = entry
        replaced = true
      }
      i += 1
    }
    if not replaced {
      push(payload["attachments"], entry)
    }
  }
  return true
}

fn _payload_object(payload) {
  let obj = {
    "updated_at": datetime.now(),
    "meta": payload["meta"],
    "message": payload["message"]
  }
  if len(payload["attachments"]) > 0 {
    obj["attachments"] = payload["attachments"]
  }
  return obj
}

# ---- writing results ---------------------------------------------------------

fn _backup_file(path) {
  let bak = path + ".bak"
  let mt = _safe_mtime(path)
  let size = fs.size(path)
  if size != nil and size <= MAX_ATOMIC_BYTES {
    fs.write(bak, fs.read_range(path, 0, size))
    let st = fs.stat(path)
    if st != nil {
      try {
        fs.chmod(bak, st["mode"] % 4096)
      } catch e {
      }
    }
  } else {
    let res = shell.run("cp -- " + quote_sh(path) + " " + quote_sh(bak))
    if res == nil or res["ok"] != true {
      error("could not create backup file '" + bak + "'")
    }
  }
  _restore_mtime(bak, mt)
}

# Write prefix_len bytes of orig (plus trailer unless trailer is nil, which
# means strip) to dest. Raises a catchable error on failure.
fn _materialize(orig, dest, prefix_len, trailer) {
  let mt = _safe_mtime(orig)
  if dest == orig and opt_backup {
    _backup_file(orig)
  }
  let total = fs.size(orig)
  let new_total = prefix_len
  if trailer != nil {
    new_total = prefix_len + len(trailer)
  }
  if dest == orig {
    if trailer == nil {
      fs.truncate(orig, prefix_len)
    } else if prefix_len <= MAX_ATOMIC_BYTES and new_total <= MAX_PACKET_BYTES {
      let clean = fs.read_range(orig, 0, prefix_len)
      fs.write_atomic(orig, clean + trailer)
    } else {
      if prefix_len < total {
        fs.truncate(orig, prefix_len)
      }
      fs.append(orig, trailer)
      _warn("file exceeds 64 MiB; metadata written without atomic replace.")
    }
  } else {
    if prefix_len <= MAX_ATOMIC_BYTES and new_total <= MAX_PACKET_BYTES {
      let clean = fs.read_range(orig, 0, prefix_len)
      let content = clean
      if trailer != nil {
        content = clean + trailer
      }
      fs.write_atomic(dest, content)
    } else {
      let res = shell.run("cp -- " + quote_sh(orig) + " " + quote_sh(dest))
      if res == nil or res["ok"] != true {
        error("could not copy '" + orig + "' to '" + dest + "'")
      }
      if prefix_len < total {
        fs.truncate(dest, prefix_len)
      }
      if trailer != nil {
        fs.append(dest, trailer)
      }
      _warn("file exceeds 64 MiB; result written without atomic replace.")
    }
  }
  _restore_mtime(dest, mt)
  return true
}

fn _write_sidecar(path, payload_obj) {
  if opt_backup and fs.exists(path) and fs.is_file(path) {
    _backup_file(path)
  }
  fs.write_atomic(path, json.stringify(payload_obj) + "\n")
  return true
}

# ---- search helpers -----------------------------------------------------------

fn _find_plain(haystack, needle, case_sensitive) {
  let out = []
  if len(needle) == 0 {
    return out
  }
  let hay = case_sensitive and haystack or _lower_ascii(haystack)
  let nee = case_sensitive and needle or _lower_ascii(needle)
  let i0 = 0
  let hl = len(hay)
  let nl = len(nee)
  while i0 + nl <= hl {
    if substr(hay, i0, nl) == nee {
      push(out, {"index": i0, "length": nl})
      i0 += nl
    } else {
      i0 += 1
    }
  }
  return out
}

# Returns an array of {"index","length"} matches, or nil with _search_error.
fn _find_matches(text_value, query) {
  _search_error = ""
  if opt_regex {
    if _contains_nul(text_value) or _contains_nul(query) {
      _search_error = "regex search does not support NUL bytes"
      return nil
    }
    let flags = opt_case_sensitive and "" or "i"
    try {
      return regex.find_all(query, text_value, flags)
    } catch e {
      _search_error = str(e)
      return nil
    }
  }
  return _find_plain(text_value, query, opt_case_sensitive)
}

fn _highlight(s, matches) {
  if not use_color_out or matches == nil or len(matches) == 0 {
    return s
  }
  let out = ""
  let pos = 0
  for m in matches {
    let idx = m["index"]
    let ln = m["length"]
    if idx >= pos and idx + ln <= len(s) {
      out += substr(s, pos, idx - pos)
      out += _paint("7", substr(s, idx, ln))
      pos = idx + ln
    }
  }
  out += substr(s, pos, len(s) - pos)
  return out
}

fn _load_hint() {
  if opt_sidecar {
    return "Fix the sidecar file, or remove it and inject again."
  }
  return "Run --strip-meta to remove the damaged trailer, then inject again."
}

fn _mode_preserved(existing, raw_flag, obf_flag) {
  if raw_flag {
    return true
  }
  if obf_flag {
    return false
  }
  if existing != nil and existing["error"] == nil {
    return not existing["obfuscated"]
  }
  return false
}

fn _compress_preserved(existing, compress_flag, raw_mode) {
  if compress_flag {
    return true
  }
  if not raw_mode and existing != nil and existing["error"] == nil and existing["compressed"] == true {
    return true
  }
  return false
}

fn _dest_for(filepath) {
  if opt_output != nil {
    return opt_output
  }
  return filepath
}

fn _trailer_label(raw_mode, compressed) {
  if raw_mode {
    return "Raw, plain JSON"
  }
  if compressed {
    return "Obfuscated, zlib-compressed"
  }
  return "Obfuscated"
}

# ---- inject -------------------------------------------------------------------

fn cmd_inject_one(filepath, msg_input, meta_pairs, attach_paths, remove_keys, clear_msg, clear_meta, clear_attach, raw_flag, obf_flag, compress_flag) {
  if msg_input == nil and len(meta_pairs) == 0 and len(attach_paths) == 0 and len(remove_keys) == 0 and not clear_msg and not clear_meta and not clear_attach {
    _fail("nothing to inject: pass --msg, --msg-file, --meta, --attach, --remove, or a --clear-* flag")
    return 1
  }
  if opt_sidecar {
    let sc_path = _resolve_sidecar_path(filepath)
    let base = _empty_payload()
    let sc_info = _load_sidecar(sc_path)
    if sc_info != nil {
      if sc_info["error"] != nil {
        if not force_mode {
          _fail("sidecar '" + sc_path + "' is unreadable: " + sc_info["detail"])
          return 1
        }
        _warn("existing sidecar is unreadable (" + sc_info["detail"] + "); it will be replaced.")
      } else {
        base = _payload_from_data(sc_info["data"])
      }
    } else if _trailer_error != "not_found" {
      _fail("sidecar '" + sc_path + "' cannot be read: " + _trailer_message(_trailer_error))
      return 1
    }
    let applied = false
    try {
      applied = _apply_edits(base, msg_input, meta_pairs, attach_paths, remove_keys, clear_msg, clear_meta, clear_attach)
    } catch e {
      _fail(str(e))
      return 1
    }
    if not applied {
      _fail(_build_error)
      return 1
    }
    if opt_dry_run {
      print("[dry-run] would store metadata in sidecar '" + sc_path + "'")
      if opt_json {
        print(json.stringify({"file": filepath, "status": "dry-run", "action": "inject", "mode": "sidecar", "sidecar": sc_path}))
      }
      return 0
    }
    try {
      _write_sidecar(sc_path, _payload_object(base))
    } catch e {
      _fail("could not write sidecar '" + sc_path + "': " + str(e))
      return 1
    }
    _say(_paint("32", "✓") + " Metadata and message stored in sidecar '" + sc_path + "'.")
    if opt_json {
      print(json.stringify({"file": filepath, "status": "ok", "action": "inject", "mode": "sidecar", "sidecar": sc_path}))
    }
    return 0
  }

  let fmt = _detect_format(filepath)
  if _is_risky_format(fmt) and not force_mode {
    _fail("'" + filepath + "' looks like " + _format_label(fmt) + ".")
    process.write_err("       Appending a trailer can break this container format.\n")
    process.write_err("       Pass --force if you really want to attach metadata.\n")
    return 1
  } else if fmt == "pdf" and not force_mode {
    _warn("PDF detected; some validators reject extra data after the EOF marker.")
  }

  let existing = extract_trailer(filepath)
  let scan_error = _trailer_error
  if existing == nil and scan_error != "not_found" and not force_mode {
    _fail("existing trailer in '" + filepath + "' cannot be read: " + _trailer_message(scan_error))
    process.write_err("       Pass --force to replace it, or repair the file first.\n")
    return 1
  }

  let payload = _empty_payload()
  let replace_offset = nil
  if existing != nil {
    replace_offset = existing["offset"]
    if existing["error"] != nil {
      _warn("existing trailer is unreadable (" + _trailer_message(existing["error"]) + "); it will be replaced.")
    } else {
      payload = _payload_from_data(existing["data"])
    }
  }

  let applied2 = false
  try {
    applied2 = _apply_edits(payload, msg_input, meta_pairs, attach_paths, remove_keys, clear_msg, clear_meta, clear_attach)
  } catch e {
    _fail(str(e))
    return 1
  }
  if not applied2 {
    _fail(_build_error)
    return 1
  }

  let raw_mode = _mode_preserved(existing, raw_flag, obf_flag)
  let compress = _compress_preserved(existing, compress_flag, raw_mode)
  let encoded = _encode_payload(_payload_object(payload), raw_mode, compress)
  if encoded == nil {
    _fail(_build_error)
    return 1
  }
  let trailer = encoded["trailer"]
  let total_size = fs.size(filepath)
  let prefix_len = total_size
  if replace_offset != nil {
    prefix_len = replace_offset
  }
  let dest = _dest_for(filepath)
  if opt_dry_run {
    let verb = replace_offset != nil and "update" or "add"
    print("[dry-run] would " + verb + " a " + str(len(trailer)) + "-byte trailer in '" + dest + "' (mode: " + _trailer_label(raw_mode, encoded["compressed"]) + ")")
    if opt_json {
      print(json.stringify({"file": dest, "status": "dry-run", "action": "inject", "mode": raw_mode and "raw" or "obfuscated", "compressed": encoded["compressed"], "trailer_bytes": len(trailer), "offset": prefix_len}))
    }
    return 0
  }
  try {
    _materialize(filepath, dest, prefix_len, trailer)
  } catch e {
    _fail("could not write '" + dest + "': " + str(e))
    return 1
  }
  if opt_json {
    print(json.stringify({"file": dest, "status": "ok", "action": replace_offset != nil and "update" or "inject", "mode": raw_mode and "raw" or "obfuscated", "compressed": encoded["compressed"], "trailer_bytes": len(trailer), "offset": prefix_len}))
  } else {
    let verb2 = "inserted into"
    if replace_offset != nil {
      verb2 = "updated in"
    }
    _say(_paint("32", "✓") + " Metadata and message " + verb2 + " '" + dest + "' [" + _trailer_label(raw_mode, encoded["compressed"]) + ", +" + str(len(trailer)) + " bytes].")
  }
  return 0
}

# ---- edit (remove / clear without a full inject) --------------------------------

fn cmd_edit_one(filepath, remove_keys, clear_msg, clear_meta, clear_attach, raw_flag, obf_flag, compress_flag) {
  if opt_sidecar {
    let sc_path2 = _resolve_sidecar_path(filepath)
    let sc_info2 = _load_sidecar(sc_path2)
    if sc_info2 == nil {
      _fail("no sidecar metadata found at '" + sc_path2 + "' to edit")
      return 1
    }
    let base2 = _empty_payload()
    if sc_info2["error"] != nil {
      if not force_mode {
        _fail("sidecar '" + sc_path2 + "' is unreadable: " + sc_info2["detail"])
        return 1
      }
      _warn("existing sidecar is unreadable (" + sc_info2["detail"] + "); it will be replaced.")
    } else {
      base2 = _payload_from_data(sc_info2["data"])
    }
    let applied3 = false
    try {
      applied3 = _apply_edits(base2, nil, [], [], remove_keys, clear_msg, clear_meta, clear_attach)
    } catch e {
      _fail(str(e))
      return 1
    }
    if not applied3 {
      _fail(_build_error)
      return 1
    }
    if opt_dry_run {
      print("[dry-run] would update sidecar '" + sc_path2 + "'")
      if opt_json {
        print(json.stringify({"file": filepath, "status": "dry-run", "action": "edit", "mode": "sidecar", "sidecar": sc_path2}))
      }
      return 0
    }
    try {
      _write_sidecar(sc_path2, _payload_object(base2))
    } catch e {
      _fail("could not write sidecar '" + sc_path2 + "': " + str(e))
      return 1
    }
    _say(_paint("32", "✓") + " Updated sidecar '" + sc_path2 + "'.")
    if opt_json {
      print(json.stringify({"file": filepath, "status": "ok", "action": "edit", "mode": "sidecar", "sidecar": sc_path2}))
    }
    return 0
  }

  let info = extract_trailer(filepath)
  if info == nil {
    if _trailer_error == "not_found" {
      _fail("no ByteMark trailer in '" + filepath + "' to edit")
    } else {
      _fail(_trailer_message(_trailer_error) + " in '" + filepath + "'")
      process.write_err("       " + _load_hint() + "\n")
    }
    return 1
  }
  let payload = _empty_payload()
  let replace_offset = info["offset"]
  if info["error"] != nil {
    if not force_mode {
      _fail("trailer in '" + filepath + "' is unreadable: " + _trailer_message(info["error"]))
      return 1
    }
    _warn("existing trailer is unreadable (" + _trailer_message(info["error"]) + "); it will be replaced.")
  } else {
    payload = _payload_from_data(info["data"])
  }
  let applied4 = false
  try {
    applied4 = _apply_edits(payload, nil, [], [], remove_keys, clear_msg, clear_meta, clear_attach)
  } catch e {
    _fail(str(e))
    return 1
  }
  if not applied4 {
    _fail(_build_error)
    return 1
  }
  let raw_mode = _mode_preserved(info, raw_flag, obf_flag)
  let compress = _compress_preserved(info, compress_flag, raw_mode)
  let encoded = _encode_payload(_payload_object(payload), raw_mode, compress)
  if encoded == nil {
    _fail(_build_error)
    return 1
  }
  let dest = _dest_for(filepath)
  if opt_dry_run {
    print("[dry-run] would rewrite the trailer in '" + dest + "' (" + str(len(encoded["trailer"])) + " bytes, mode: " + _trailer_label(raw_mode, encoded["compressed"]) + ")")
    if opt_json {
      print(json.stringify({"file": dest, "status": "dry-run", "action": "edit", "mode": raw_mode and "raw" or "obfuscated", "compressed": encoded["compressed"], "trailer_bytes": len(encoded["trailer"]), "offset": replace_offset}))
    }
    return 0
  }
  try {
    _materialize(filepath, dest, replace_offset, encoded["trailer"])
  } catch e {
    _fail("could not write '" + dest + "': " + str(e))
    return 1
  }
  if opt_json {
    print(json.stringify({"file": dest, "status": "ok", "action": "edit", "mode": raw_mode and "raw" or "obfuscated", "compressed": encoded["compressed"], "trailer_bytes": len(encoded["trailer"]), "offset": replace_offset}))
  } else {
    _say(_paint("32", "✓") + " Updated metadata in '" + dest + "'.")
  }
  return 0
}

# ---- read ---------------------------------------------------------------------

fn cmd_read_one(filepath) {
  let info = _load_unified(filepath)
  if info == nil {
    if _trailer_error == "not_found" {
      if opt_json {
        print(json.stringify({"file": filepath, "status": "not_found"}))
      } else {
        print("No ByteMark metadata/message found in '" + filepath + "'.")
      }
      return 0
    }
    if opt_json {
      print(json.stringify({"file": filepath, "status": _trailer_error, "detail": _trailer_message(_trailer_error)}))
    } else {
      _fail(_trailer_message(_trailer_error) + " in '" + filepath + "'.")
      process.write_err("       " + _load_hint() + "\n")
    }
    return 1
  }
  if info["error"] != nil {
    let detail = info["detail"]
    if detail == nil {
      detail = _trailer_message(info["error"])
    }
    if opt_json {
      print(json.stringify({"file": filepath, "status": info["error"], "detail": detail, "offset": info["offset"], "trailer_bytes": info["total_trailer_bytes"]}))
    } else {
      print(_paint("1;36", "=== METADATA & MESSAGE (" + filepath + ") ==="))
      print(_paint("2", "Status") + "        : " + _paint("31;1", "CORRUPT"))
      print(_paint("2", "Detail") + "        : " + detail)
      print(_paint("2", "Byte offset") + "   : " + str(info["offset"]) + " (trailer size: " + str(info["total_trailer_bytes"]) + " bytes)")
      print("")
      print("A trailer was found but cannot be read safely.")
      if opt_sidecar {
        print("Fix or remove the sidecar file: '" + _resolve_sidecar_path(filepath) + "'")
      } else {
        print("Run: bytemark '" + filepath + "' --strip-meta")
      }
    }
    return 1
  }
  let d = info["data"]
  let payload = _payload_from_data(d)
  let meta = payload["meta"]
  let message = payload["message"]
  let updated = ""
  if d["updated_at"] != nil {
    updated = d["updated_at"]
  }
  let mode_name = "obfuscated"
  let mode_text = "Obfuscated (not encryption)"
  if opt_sidecar {
    mode_name = "sidecar"
    mode_text = "Sidecar (plain JSON file)"
  } else if not info["obfuscated"] {
    mode_name = "raw"
    mode_text = "Raw (plain JSON)"
  }
  if info["compressed"] == true {
    mode_text = mode_text + ", zlib-compressed"
  }
  let integrity_text = "Unchecked (legacy raw payload without checksum)"
  if opt_sidecar {
    integrity_text = "Unchecked (sidecar files carry no checksum)"
  } else if info["integrity"] == "ok" {
    integrity_text = "OK (checksum verified)"
    if info["compressed"] == true {
      integrity_text = "OK (checksum verified, zlib-compressed)"
    }
  }
  let attach_summary = []
  let attach_total = 0
  for entry in payload["attachments"] {
    let raw = crypto.base64_decode(entry["data"])
    let sz = raw == nil and 0 or len(raw)
    attach_total += sz
    push(attach_summary, {"name": entry["name"], "size": sz})
  }
  if opt_json {
    let out = {
      "file": filepath,
      "status": "ok",
      "mode": mode_name,
      "compressed": info["compressed"] == true,
      "integrity": info["integrity"],
      "updated_at": updated,
      "meta": meta,
      "message": message,
      "attachments": attach_summary
    }
    if opt_sidecar {
      out["sidecar"] = _resolve_sidecar_path(filepath)
      out["offset"] = 0
      out["trailer_bytes"] = info["total_trailer_bytes"]
    } else {
      out["format"] = _detect_format(filepath)
      out["size"] = fs.size(filepath)
      out["offset"] = info["offset"]
      out["trailer_bytes"] = info["total_trailer_bytes"]
    }
    print(json.stringify(out))
    return 0
  }
  print(_paint("1;36", "=== METADATA & MESSAGE (" + filepath + ") ==="))
  if not opt_sidecar {
    let fmt = _detect_format(filepath)
    if fmt != "" {
      print(_paint("2", "Format") + "       : " + _format_label(fmt))
    }
    let fsize = fs.size(filepath)
    print(_paint("2", "File size") + "    : " + _human(fsize) + " (" + str(fsize) + " bytes)")
    print(_paint("2", "Trailer") + "      : " + str(info["total_trailer_bytes"]) + " bytes at offset " + str(info["offset"]) + " (0x" + _hex_n(info["offset"], 1) + ")")
  } else {
    print(_paint("2", "Sidecar") + "      : " + _resolve_sidecar_path(filepath))
  }
  print(_paint("2", "Mode") + "         : " + mode_text)
  print(_paint("2", "Integrity") + "    : " + _paint("32", "✓") + " " + integrity_text)
  if updated != "" {
    print(_paint("2", "Stored at") + "    : " + updated)
  }
  if len(attach_summary) > 0 {
    print(_paint("2", "Attachments") + "  : " + str(len(attach_summary)) + " file(s), " + _human(attach_total) + " total")
  }
  print("")
  let m_keys = _sorted_keys(meta)
  if len(m_keys) > 0 {
    print(_paint("1;36", "[Metadata]"))
    for k in m_keys {
      print("  " + _paint("36", str(k)) + " : " + str(meta[k]))
    }
    print("")
  }
  if message != "" {
    print(_paint("1;36", "[Message]"))
    print(message)
  }
  if len(attach_summary) > 0 {
    if message != "" {
      print("")
    }
    print(_paint("1;36", "[Attachments]"))
    for entry in attach_summary {
      print("  - " + entry["name"] + " (" + str(entry["size"]) + " bytes)")
    }
  }
  return 0
}

# ---- search -------------------------------------------------------------------

fn cmd_search_one(filepath, query) {
  let info = _load_unified(filepath)
  if info == nil {
    if _trailer_error == "not_found" {
      if opt_json {
        print(json.stringify({"file": filepath, "status": "not_found", "query": query}))
      } else {
        print("File '" + filepath + "' has no ByteMark metadata/message: " + _trailer_message(_trailer_error) + ".")
      }
      return 1
    }
    if opt_json {
      print(json.stringify({"file": filepath, "status": _trailer_error, "detail": _trailer_message(_trailer_error), "query": query}))
    } else {
      _fail("ByteMark trailer in '" + filepath + "' is unreadable: " + _trailer_message(_trailer_error) + ".")
      process.write_err("       " + _load_hint() + "\n")
    }
    return 1
  }
  if info["error"] != nil {
    let detail2 = info["detail"]
    if detail2 == nil {
      detail2 = _trailer_message(info["error"])
    }
    if opt_json {
      print(json.stringify({"file": filepath, "status": info["error"], "detail": detail2, "query": query}))
    } else {
      _fail("ByteMark trailer in '" + filepath + "' is unreadable: " + detail2 + ".")
      process.write_err("       " + _load_hint() + "\n")
    }
    return 1
  }
  let payload = _payload_from_data(info["data"])
  let meta = payload["meta"]
  let message = payload["message"]
  let found = false
  let json_matches = []
  let text_lines = []
  for k in _sorted_keys(meta) {
    let val = str(meta[k])
    let km = _find_matches(str(k), query)
    if km == nil {
      _fail(_search_error)
      return 1
    }
    let vm = _find_matches(val, query)
    if vm == nil {
      _fail(_search_error)
      return 1
    }
    if len(km) > 0 or len(vm) > 0 {
      found = true
      push(text_lines, "  [Meta] " + _highlight(str(k), km) + " = " + _highlight(val, vm))
      for m in km {
        push(json_matches, {"field": "meta", "key": str(k), "where": "key", "index": m["index"], "text": m["text"] != nil and m["text"] or substr(str(k), m["index"], m["length"])})
      }
      for m in vm {
        push(json_matches, {"field": "meta", "key": str(k), "where": "value", "index": m["index"], "text": m["text"] != nil and m["text"] or substr(val, m["index"], m["length"])})
      }
    }
  }
  if message != "" {
    let lines = text.split(message, "\n")
    let line_no = 1
    for line in lines {
      let lm = _find_matches(line, query)
      if lm == nil {
        _fail(_search_error)
        return 1
      }
      if len(lm) > 0 {
        found = true
        push(text_lines, "  [Message line " + str(line_no) + "] " + _highlight(line, lm))
        for m in lm {
          push(json_matches, {"field": "message", "line": line_no, "where": "message", "index": m["index"], "text": m["text"] != nil and m["text"] or substr(line, m["index"], m["length"])})
        }
      }
      line_no += 1
    }
  }
  if opt_json {
    print(json.stringify({
      "file": filepath,
      "status": "ok",
      "query": query,
      "case_sensitive": opt_case_sensitive,
      "regex": opt_regex,
      "matches": json_matches
    }))
    return 0
  }
  print("Search results for '" + query + "' in '" + filepath + "':")
  if not found {
    print("  (no matches)")
  }
  for line in text_lines {
    print(line)
  }
  return 0
}

# ---- get ------------------------------------------------------------------------

fn cmd_get_one(filepath, key) {
  let info = _load_unified(filepath)
  if info == nil or info["error"] != nil {
    let detail = _trailer_message(_trailer_error)
    if info != nil and info["detail"] != nil {
      detail = info["detail"]
    }
    if opt_json {
      print(json.stringify({"file": filepath, "key": key, "status": _trailer_error == "ok" and info["error"] or _trailer_error, "detail": detail, "found": false}))
    } else {
      _fail(detail + " in '" + filepath + "'.")
      process.write_err("       " + _load_hint() + "\n")
    }
    return 1
  }
  let payload = _payload_from_data(info["data"])
  let value = nil
  let found = false
  if key == "message" {
    value = payload["message"]
    found = true
  } else if payload["meta"][key] != nil {
    value = str(payload["meta"][key])
    found = true
  }
  if not found {
    if opt_json {
      print(json.stringify({"file": filepath, "key": key, "status": "not_found", "value": nil, "found": false}))
    } else {
      _fail("key '" + key + "' not found in '" + filepath + "'.")
    }
    return 1
  }
  if opt_json {
    print(json.stringify({"file": filepath, "key": key, "status": "ok", "value": value, "found": true}))
  } else {
    process.write(str(value) + "\n")
  }
  return 0
}

# ---- verify ---------------------------------------------------------------------

fn cmd_verify_one(filepath) {
  let info = _load_unified(filepath)
  if info == nil {
    if opt_json {
      print(json.stringify({"file": filepath, "status": _trailer_error, "ok": false}))
    } else if _trailer_error == "not_found" {
      print(_paint("31;1", "✗") + " '" + filepath + "': no ByteMark trailer found.")
    } else {
      _fail(_trailer_message(_trailer_error) + " in '" + filepath + "'.")
    }
    return 1
  }
  if info["error"] != nil {
    let detail = info["detail"]
    if detail == nil {
      detail = _trailer_message(info["error"])
    }
    if opt_json {
      print(json.stringify({"file": filepath, "status": info["error"], "ok": false, "detail": detail, "offset": info["offset"], "trailer_bytes": info["total_trailer_bytes"]}))
    } else {
      print(_paint("31;1", "✗") + " '" + filepath + "': trailer is " + info["error"] + " (" + detail + ").")
    }
    return 1
  }
  let mode_name2 = "obfuscated"
  if opt_sidecar {
    mode_name2 = "sidecar"
  } else if not info["obfuscated"] {
    mode_name2 = "raw"
  }
  if opt_json {
    print(json.stringify({
      "file": filepath,
      "status": "ok",
      "ok": true,
      "mode": mode_name2,
      "compressed": info["compressed"] == true,
      "integrity": info["integrity"],
      "offset": info["offset"],
      "trailer_bytes": info["total_trailer_bytes"]
    }))
  } else {
    let what = "trailer OK"
    if opt_sidecar {
      what = "sidecar metadata OK"
    }
    print(_paint("32", "✓") + " '" + filepath + "': " + what + " (" + mode_name2 + ", integrity: " + info["integrity"] + ").")
  }
  return 0
}

# ---- strip ------------------------------------------------------------------------

fn cmd_strip_one(filepath) {
  if opt_sidecar {
    let sc_path3 = _resolve_sidecar_path(filepath)
    if not fs.exists(sc_path3) {
      if opt_json {
        print(json.stringify({"file": filepath, "status": "not_found", "action": "strip", "sidecar": sc_path3}))
      } else {
        print("No sidecar found at '" + sc_path3 + "'.")
      }
      return 0
    }
    if opt_dry_run {
      print("[dry-run] would remove sidecar '" + sc_path3 + "'")
      if opt_json {
        print(json.stringify({"file": filepath, "status": "dry-run", "action": "strip", "sidecar": sc_path3}))
      }
      return 0
    }
    try {
      fs.remove(sc_path3)
    } catch e {
      _fail("could not remove sidecar '" + sc_path3 + "': " + str(e))
      return 1
    }
    _say(_paint("32", "✓") + " Removed sidecar '" + sc_path3 + "'.")
    if opt_json {
      print(json.stringify({"file": filepath, "status": "ok", "action": "strip", "sidecar": sc_path3}))
    }
    return 0
  }
  let info = extract_trailer(filepath)
  if info == nil {
    if _trailer_error == "not_found" {
      if opt_json {
        print(json.stringify({"file": filepath, "status": "not_found", "action": "strip"}))
      } else {
        print("No ByteMark trailer to remove in '" + filepath + "'.")
      }
      return 0
    }
    if opt_json {
      print(json.stringify({"file": filepath, "status": _trailer_error, "action": "strip", "detail": _trailer_message(_trailer_error)}))
    } else {
      _fail(_trailer_message(_trailer_error) + " in '" + filepath + "'.")
      process.write_err("       The trailer boundary cannot be determined, so nothing was cut.\n")
    }
    return 1
  }
  let dest = _dest_for(filepath)
  if opt_dry_run {
    print("[dry-run] would remove the " + str(info["total_trailer_bytes"]) + "-byte trailer from '" + dest + "'")
    if opt_json {
      print(json.stringify({"file": dest, "status": "dry-run", "action": "strip", "removed_bytes": info["total_trailer_bytes"], "offset": info["offset"]}))
    }
    return 0
  }
  try {
    _materialize(filepath, dest, info["offset"], nil)
  } catch e {
    _fail("could not write '" + dest + "': " + str(e))
    return 1
  }
  if opt_json {
    print(json.stringify({"file": dest, "status": "ok", "action": "strip", "removed_bytes": info["total_trailer_bytes"], "offset": info["offset"]}))
  } else {
    _say(_paint("32", "✓") + " Removed " + str(info["total_trailer_bytes"]) + "-byte trailer from '" + dest + "'. File size restored.")
  }
  return 0
}

# ---- extract ----------------------------------------------------------------------

fn _sorted_strings(items) {
  let remaining = []
  for item in items {
    push(remaining, item)
  }
  let out = []
  while len(remaining) > 0 {
    let best = 0
    let i = 1
    while i < len(remaining) {
      if _cmp_str(str(remaining[i]), str(remaining[best])) < 0 {
        best = i
      }
      i += 1
    }
    push(out, remaining[best])
    remaining = _without_index(remaining, best)
  }
  return out
}

fn _safe_attach_name(name) {
  let base = _basename(name)
  if base == "" or base == "." or base == ".." {
    return nil
  }
  for ch in base {
    if ch == "/" or ch == "\\" or ord(ch) == 0 {
      return nil
    }
  }
  return base
}

fn cmd_extract_one(filepath, target) {
  let info = _load_unified(filepath)
  if info == nil or info["error"] != nil {
    let detail = _trailer_message(_trailer_error)
    if info != nil and info["detail"] != nil {
      detail = info["detail"]
    }
    if opt_json {
      print(json.stringify({"file": filepath, "status": "corrupt", "detail": detail}))
    } else {
      _fail(detail + " in '" + filepath + "'.")
      process.write_err("       " + _load_hint() + "\n")
    }
    return 1
  }
  let payload = _payload_from_data(info["data"])
  let attachments = payload["attachments"]
  if len(attachments) == 0 {
    _fail("no attachments are stored in '" + filepath + "'.")
    return 1
  }
  let selected = []
  let is_all = target == "all" or target == "*"
  if is_all {
    for entry in attachments {
      push(selected, entry)
    }
  } else {
    let found_entry = nil
    for entry in attachments {
      if entry["name"] == target {
        found_entry = entry
      }
    }
    if found_entry == nil {
      let idx = int(target)
      if idx != nil and idx >= 0 and idx < len(attachments) {
        found_entry = attachments[idx]
      }
    }
    if found_entry == nil {
      let names = ""
      for entry in attachments {
        if names != "" {
          names += ", "
        }
        names += entry["name"]
      }
      _fail("attachment '" + target + "' not found in '" + filepath + "'. Available: " + names)
      return 1
    }
    push(selected, found_entry)
  }
  let written = []
  let plan_lines = []
  for entry in selected {
    let safe = _safe_attach_name(entry["name"])
    if safe == nil {
      _fail("attachment name '" + entry["name"] + "' is not a safe file name")
      return 1
    }
    let raw = crypto.base64_decode(entry["data"])
    if raw == nil {
      _fail("attachment '" + entry["name"] + "' cannot be decoded")
      return 1
    }
    let dest = ""
    if not is_all and len(selected) == 1 and opt_output != nil {
      if fs.is_dir(opt_output) {
        dest = _join(opt_output, safe)
      } else {
        dest = opt_output
      }
    } else if is_all {
      let dir = opt_output == nil and "." or opt_output
      dest = _join(dir, safe)
    } else {
      dest = _join(".", safe)
    }
    push(plan_lines, dest)
    push(written, {"name": entry["name"], "path": dest, "size": len(raw)})
    if opt_dry_run {
      print("[dry-run] would extract '" + entry["name"] + "' (" + str(len(raw)) + " bytes) to '" + dest + "'")
    } else {
      let parent = _dirname(dest)
      if parent != "." and parent != "" {
        _mkdir_p(parent)
      }
      try {
        fs.write_atomic(dest, raw)
      } catch e {
        _fail("could not write '" + dest + "': " + str(e))
        return 1
      }
      _say("Extracted '" + entry["name"] + "' -> '" + dest + "' (" + str(len(raw)) + " bytes)")
    }
  }
  if opt_json {
    if opt_dry_run {
      print(json.stringify({"file": filepath, "status": "dry-run", "action": "extract", "extracted": written}))
    } else {
      print(json.stringify({"file": filepath, "status": "ok", "action": "extract", "extracted": written}))
    }
  }
  return 0
}

# ---- scan ---------------------------------------------------------------------------

fn _scan_collect(dir, recursive, out) {
  let entries = fs.list(dir)
  if entries == nil {
    return
  }
  for name in entries {
    let path = _join(dir, name)
    let st = fs.stat(path)
    if st == nil {
      continue
    }
    if st["is_dir"] and not st["is_symlink"] {
      if recursive {
        _scan_collect(path, recursive, out)
      }
    } else if st["is_file"] {
      let info = extract_trailer(path)
      if info != nil {
        push(out, path)
      }
    }
  }
}

fn cmd_scan_one(target) {
  let paths = []
  if fs.is_file(target) {
    let info = extract_trailer(target)
    if info != nil {
      push(paths, target)
    }
  } else if fs.is_dir(target) {
    _scan_collect(target, opt_recursive, paths)
  } else {
    _fail("'" + target + "' is neither a file nor a directory")
    return 1
  }
  let sorted = _sorted_strings(paths)
  let rows = []
  for path in sorted {
    let info = extract_trailer(path)
    let updated = ""
    let mode_name = "obfuscated"
    if info["data"] != nil and info["data"]["updated_at"] != nil {
      updated = info["data"]["updated_at"]
    }
    if not info["obfuscated"] {
      mode_name = "raw"
    }
    push(rows, {
      "file": path,
      "status": info["error"] == nil and "ok" or info["error"],
      "mode": mode_name,
      "compressed": info["compressed"] == true,
      "offset": info["offset"],
      "trailer_bytes": info["total_trailer_bytes"],
      "updated_at": updated
    })
  }
  if opt_json {
    print(json.stringify({"target": target, "status": "ok", "recursive": opt_recursive, "count": len(rows), "files": rows}))
    return 0
  }
  if len(rows) == 0 {
    print("No files with ByteMark trailers found under '" + target + "'.")
    return 0
  }
  for row in rows {
    let line = "  " + row["file"] + "  [" + row["mode"] + "]  trailer " + str(row["trailer_bytes"]) + " bytes at offset " + str(row["offset"])
    if row["status"] != "ok" {
      line += "  " + _paint("31;1", "CORRUPT (" + row["status"] + ")")
    }
    print(line)
  }
  print("Found " + str(len(rows)) + " file(s) with ByteMark trailers under '" + target + "'.")
  return 0
}

# ---- viewer ---------------------------------------------------------------------------

fn _byte_color(c) {
  if c == 0 {
    return "2"
  }
  if c >= 32 and c <= 126 {
    return "32"
  }
  return "33"
}

fn cmd_view_native(filepath, mode, count) {
  let total = fs.size(filepath)
  if total == nil {
    _fail("file '" + filepath + "' not found or not a regular file")
    return 1
  }
  let start = 0
  if mode == "tail" and count != nil {
    start = total - count * 16
    if start < 0 {
      start = 0
    }
  }
  let marker = _quick_trailer_offset(filepath)
  let marker_pending = marker != nil
  if marker_pending and marker <= start {
    print(_paint("1;33", "<<< ByteMark trailer starts here (offset 0x" + _hex_n(marker, 1) + ") >>>"))
    marker_pending = false
  }
  let offset = start
  let lines_done = 0
  while offset < total {
    if count != nil and lines_done >= count {
      break
    }
    let chunk_want = 2048
    if count != nil {
      let remaining = (count - lines_done) * 16
      if remaining < chunk_want {
        chunk_want = remaining
      }
    }
    if total - offset < chunk_want {
      chunk_want = total - offset
    }
    let data = fs.read_range(filepath, offset, chunk_want)
    if data == nil or len(data) == 0 {
      break
    }
    let i = 0
    while i < len(data) {
      let line_off = offset + i
      if marker_pending and marker >= line_off and marker < line_off + 16 {
        print(_paint("1;33", "<<< ByteMark trailer starts here (offset 0x" + _hex_n(marker, 1) + ") >>>"))
        marker_pending = false
      }
      let ln = len(data) - i
      if ln > 16 {
        ln = 16
      }
      let hex1 = ""
      let hex2 = ""
      let asc = ""
      let j = 0
      while j < 16 {
        let token = "  "
        let token_painted = "  "
        let asc_ch = " "
        if j < ln {
          let byte_str = substr(data, i + j, 1)
          let c = ord(byte_str)
          token = crypto.hex_encode(byte_str)
          token_painted = _paint(_byte_color(c), token)
          if c >= 32 and c <= 126 {
            asc_ch = chr(c)
          } else {
            asc_ch = "."
          }
          asc_ch = _paint(_byte_color(c), asc_ch)
        }
        if j < 8 {
          if j > 0 {
            hex1 += " "
          }
          hex1 += token_painted
        } else {
          if j > 8 {
            hex2 += " "
          }
          hex2 += token_painted
        }
        asc += asc_ch
        j += 1
      }
      print(_paint("2", _hex_n(line_off, 8)) + "  " + hex1 + "  " + hex2 + "  |" + asc + "|")
      lines_done += 1
      i += 16
    }
    offset += len(data)
  }
  return 0
}

fn cmd_view_one(filepath, tool, mode, count) {
  if tool == "native" {
    return cmd_view_native(filepath, mode, count)
  }
  if shell.which(tool) == nil {
    _fail("command '" + tool + "' is not installed on this system")
    return 1
  }
  if mode != nil and shell.which(mode) == nil {
    _fail("command '" + mode + "' is not installed on this system")
    return 1
  }
  let safe_file = quote_sh(filepath)
  let cmd = tool == "hexdump" and "hexdump -C " + safe_file or tool + " " + safe_file
  if mode != nil {
    cmd += " | " + mode + " -n " + str(count)
  }
  let res = shell.run(cmd)
  if res == nil or res["ok"] != true {
    if res != nil and res["err"] != nil and res["err"] != "" {
      process.write_err(res["err"])
    }
    let status = res == nil and 1 or res["status"]
    if status == nil or status < 1 {
      status = 1
    }
    if status > 255 {
      status = 255
    }
    return status
  }
  process.write(res["out"])
  return 0
}

# ---- usage ------------------------------------------------------------------------

fn usage() {
  print("ByteMark :: v" + VERSION_STR)
  print("")
  print("Embed metadata and a message in any file without changing its")
  print("original bytes. The payload is appended as a trailer. By default it")
  print("is obfuscated with a SHA-256 based XOR stream and a checksum protects")
  print("it. That is obfuscation only, not encryption.")
  print("")
  print("Usage:")
  print("  bytemark <file> [options]                view file (native hex viewer by default)")
  print("  bytemark <file> --inject [options]       add or update metadata/message")
  print("  bytemark <file> --read-meta              show metadata and message")
  print("  bytemark <file> --search <text>          search metadata/message (case-insensitive by default)")
  print("  bytemark <file> --get <key>              print one metadata value (or \"message\")")
  print("  bytemark <file> --remove <key>           remove a metadata key (rewrites the trailer)")
  print("  bytemark <file> --clear-msg              clear the message (rewrites the trailer)")
  print("  bytemark <file> --clear-meta             clear all metadata (rewrites the trailer)")
  print("  bytemark <file> --extract <name|all>     extract stored attachments")
  print("  bytemark <file> --verify                 check trailer integrity")
  print("  bytemark <file> --strip-meta             remove trailer, restoring the original bytes")
  print("  bytemark <dir>  --scan [--recursive]     list files that carry a trailer")
  print("")
  print("Inject options:")
  print("  --msg <text>            message text")
  print("  --msg-file <path|->     read the message from a file, or from stdin with -")
  print("  --meta <key=value>      metadata pair, repeatable")
  print("  --attach <path>         attach a binary file, repeatable")
  print("  --raw                   store the payload as plain JSON (with checksum)")
  print("  --obfuscate             force obfuscated storage when updating")
  print("  --compress              zlib-compress the payload (obfuscated mode only)")
  print("")
  print("Options:")
  print("  --force                 allow risky container formats / replace unreadable trailers")
  print("  --case-sensitive        make --search case-sensitive (default: insensitive)")
  print("  --regex                 treat the search text as a POSIX ERE pattern")
  print("  --tool <name>           viewer tool: native (default), xxd, hexdump, cat")
  print("  --head <n> | --tail <n> show the first/last n lines (viewer)")
  print("  --backup                write <file>.bak before modifying a file in place")
  print("  --dry-run               report what would change without writing")
  print("  --output <path>         write the result to <path> instead of modifying in place")
  print("  --sidecar[=<path>]      store metadata in a JSON sidecar file instead of a trailer")
  print("  --no-preserve-times     do not restore the original modification time")
  print("  --json                  machine-readable output")
  print("  --quiet                 suppress informational output")
  print("  --color=<auto|always|never>")
  print("  --no-color              same as --color=never")
  print("  -h, --help              show this help")
  print("  -v, --version           show the version")
  print("  --                      treat the following arguments as file names")
  print("")
  print("Notes:")
  print("  * ZIP, gzip, bzip2, xz, 7z and RAR files are refused by default")
  print("    because an appended trailer can break them; pass --force to override.")
  print("  * Without --raw/--obfuscate, updating keeps the existing storage mode.")
  print("  * Multiple files may be given for --read-meta, --search, --get, --verify,")
  print("    --strip-meta, --inject, --remove/--clear-* and the viewer.")
}

fn _read_stdin_all() {
  let out = ""
  let first = true
  while true {
    let line = input()
    if line == nil {
      break
    }
    if not first {
      out += "\n"
    }
    out += line
    first = false
  }
  return out
}

fn _split_eq(a) {
  let idx = text.index_of(a, "=")
  if idx < 0 {
    return nil
  }
  return [substr(a, 0, idx), substr(a, idx + 1, len(a) - idx - 1)]
}

# ---- argument parsing and dispatch --------------------------------------------------

if argc() < 1 {
  usage()
  exit(1)
}

let files = []
let action = "view"
let tool = "native"
let view_mode = nil
let view_count = nil
let msg_input = nil
let msg_file = nil
let meta_list = []
let attach_list = []
let remove_list = []
let search_query = nil
let get_key = nil
let extract_target = nil
let raw_flag = false
let obf_flag = false
let compress_flag = false
let clear_msg = false
let clear_meta = false
let clear_attach = false
let edit_requested = false

let bare_flags = ["--inject", "--read-meta", "--strip-meta", "--verify", "--scan", "--list", "--raw", "--obfuscate", "--compress", "--force", "--quiet", "--json", "--dry-run", "--backup", "--case-sensitive", "--regex", "--recursive", "--clear-msg", "--clear-meta", "--clear-attachments", "--no-color", "--no-preserve-times", "--help", "--version"]

let i = 0
let no_flags = false
while i < argc() {
  let a = arg(i)
  if not no_flags and a == "--" {
    no_flags = true
    i += 1
    continue
  }
  let name = a
  let inline_val = nil
  let has_inline = false
  if not no_flags and text.starts_with(a, "--") {
    let parts = _split_eq(a)
    if parts != nil {
      name = parts[0]
      inline_val = parts[1]
      has_inline = true
    }
  }
  if has_inline and _contains_str(bare_flags, name) {
    _fail("option '" + name + "' does not take a value")
    exit(1)
  }

  if not no_flags and (name == "-h" or name == "--help") {
    usage()
    exit(0)
  } else if not no_flags and (name == "-v" or name == "--version") {
    print("bytemark " + VERSION_STR)
    exit(0)
  } else if not no_flags and name == "--inject" {
    action = "inject"
    i += 1
  } else if not no_flags and name == "--read-meta" {
    action = "read"
    i += 1
  } else if not no_flags and name == "--strip-meta" {
    action = "strip"
    i += 1
  } else if not no_flags and name == "--verify" {
    action = "verify"
    i += 1
  } else if not no_flags and (name == "--scan" or name == "--list") {
    action = "scan"
    i += 1
  } else if not no_flags and name == "--raw" {
    raw_flag = true
    i += 1
  } else if not no_flags and name == "--obfuscate" {
    obf_flag = true
    i += 1
  } else if not no_flags and name == "--compress" {
    compress_flag = true
    i += 1
  } else if not no_flags and name == "--force" {
    force_mode = true
    i += 1
  } else if not no_flags and name == "--quiet" {
    opt_quiet = true
    i += 1
  } else if not no_flags and name == "--json" {
    opt_json = true
    i += 1
  } else if not no_flags and name == "--dry-run" {
    opt_dry_run = true
    i += 1
  } else if not no_flags and name == "--backup" {
    opt_backup = true
    i += 1
  } else if not no_flags and name == "--case-sensitive" {
    opt_case_sensitive = true
    i += 1
  } else if not no_flags and name == "--regex" {
    opt_regex = true
    i += 1
  } else if not no_flags and name == "--recursive" {
    opt_recursive = true
    i += 1
  } else if not no_flags and name == "--clear-msg" {
    clear_msg = true
    edit_requested = true
    i += 1
  } else if not no_flags and name == "--clear-meta" {
    clear_meta = true
    edit_requested = true
    i += 1
  } else if not no_flags and name == "--clear-attachments" {
    clear_attach = true
    edit_requested = true
    i += 1
  } else if not no_flags and name == "--no-color" {
    opt_color = "never"
    i += 1
  } else if not no_flags and name == "--no-preserve-times" {
    opt_preserve_times = false
    i += 1
  } else if not no_flags and name == "--sidecar" {
    opt_sidecar = true
    if has_inline {
      if inline_val == "" {
        _fail("option '--sidecar=' requires a non-empty path")
        exit(1)
      }
      opt_sidecar_path = inline_val
    }
    i += 1
  } else if not no_flags and (name == "--msg" or name == "--msg-file" or name == "--meta" or name == "--attach" or name == "--remove" or name == "--get" or name == "--search" or name == "--extract" or name == "--output" or name == "--tool" or name == "--color" or name == "--head" or name == "--tail") {
    let value = inline_val
    let consumed = 1
    if not has_inline {
      value = arg(i + 1)
      consumed = 2
      if value == nil {
        _fail("option '" + name + "' requires a value")
        exit(1)
      }
    }
    if name == "--msg" {
      msg_input = value
    } else if name == "--msg-file" {
      msg_file = value
    } else if name == "--meta" {
      if value == "" {
        _fail("option '--meta' requires a non-empty key=value pair")
        exit(1)
      }
      push(meta_list, value)
    } else if name == "--attach" {
      push(attach_list, value)
    } else if name == "--remove" {
      if value == "" {
        _fail("option '--remove' requires a non-empty key")
        exit(1)
      }
      push(remove_list, value)
      edit_requested = true
    } else if name == "--get" {
      if value == "" {
        _fail("option '--get' requires a non-empty key")
        exit(1)
      }
      action = "get"
      get_key = value
    } else if name == "--search" {
      if value == "" {
        _fail("option '--search' requires a non-empty query")
        exit(1)
      }
      action = "search"
      search_query = value
    } else if name == "--extract" {
      if value == "" {
        _fail("option '--extract' requires a name, an index, or 'all'")
        exit(1)
      }
      action = "extract"
      extract_target = value
    } else if name == "--output" {
      if value == "" {
        _fail("option '--output' requires a non-empty path")
        exit(1)
      }
      opt_output = value
    } else if name == "--tool" {
      if value != "native" and value != "xxd" and value != "hexdump" and value != "cat" {
        _fail("tool '" + value + "' is not supported. Choose: native, xxd, hexdump, cat")
        exit(1)
      }
      tool = value
    } else if name == "--color" {
      if value != "auto" and value != "always" and value != "never" {
        _fail("--color must be auto, always, or never")
        exit(1)
      }
      opt_color = value
    } else if name == "--head" or name == "--tail" {
      if view_mode != nil {
        _fail("pass only one of --head or --tail")
        exit(1)
      }
      let n = int(value)
      if n == nil or n < 1 {
        _fail(name + " requires a positive integer (>= 1)")
        exit(1)
      }
      view_mode = substr(name, 2, len(name) - 2)
      view_count = n
    }
    i += consumed
  } else if not no_flags and text.starts_with(a, "-") and a != "-" {
    _fail("unknown option '" + a + "'. Use --help for the full option list.")
    exit(1)
  } else {
    push(files, a)
    i += 1
  }
}

_init_color()

if len(files) == 0 {
  _fail("target file is missing")
  usage()
  exit(1)
}
if opt_sidecar and opt_output != nil {
  _fail("--sidecar cannot be combined with --output")
  exit(1)
}
if opt_recursive and action != "scan" {
  _fail("--recursive requires --scan")
  exit(1)
}
if action == "scan" and len(files) > 1 {
  _fail("--scan takes exactly one directory or file")
  exit(1)
}
if opt_output != nil and len(files) > 1 and action != "extract" {
  _fail("--output takes exactly one target file")
  exit(1)
}
if action == "view" and edit_requested {
  action = "edit"
} else if edit_requested and action != "inject" and action != "edit" {
  _fail("--remove and --clear-* require --inject, or use them on their own to edit a trailer")
  exit(1)
}
if (msg_input != nil or msg_file != nil or len(meta_list) > 0 or len(attach_list) > 0) and action != "inject" {
  _fail("--msg, --msg-file, --meta and --attach require --inject")
  exit(1)
}
if opt_sidecar and (raw_flag or compress_flag) {
  _warn("--raw/--compress have no effect with --sidecar and are ignored.")
}

if action != "scan" {
  for f in files {
    if f == "-" {
      _fail("'-' is only supported as a --msg-file value")
      exit(1)
    }
    if not fs.exists(f) or not fs.is_file(f) {
      _fail("file '" + f + "' not found or not a regular file")
      exit(1)
    }
  }
}

if action == "inject" and msg_file != nil and msg_file != "-" {
  if not fs.exists(msg_file) or not fs.is_file(msg_file) {
    _fail("message file '" + msg_file + "' not found")
    exit(1)
  }
  try {
    msg_input = fs.read(msg_file)
  } catch e {
    _fail("message file '" + msg_file + "' could not be read: " + str(e))
    exit(1)
  }
}
if action == "inject" and msg_file == "-" {
  msg_input = _read_stdin_all()
}

let final_status = 0
if action == "scan" {
  final_status = cmd_scan_one(files[0])
} else if action == "view" {
  for f in files {
    let rc = cmd_view_one(f, tool, view_mode, view_count)
    if rc != 0 and final_status == 0 {
      final_status = rc
    }
  }
} else {
  for f in files {
    let rc = 0
    if action == "inject" {
      rc = cmd_inject_one(f, msg_input, meta_list, attach_list, remove_list, clear_msg, clear_meta, clear_attach, raw_flag, obf_flag, compress_flag)
    } else if action == "read" {
      rc = cmd_read_one(f)
    } else if action == "search" {
      rc = cmd_search_one(f, search_query)
    } else if action == "get" {
      rc = cmd_get_one(f, get_key)
    } else if action == "verify" {
      rc = cmd_verify_one(f)
    } else if action == "strip" {
      rc = cmd_strip_one(f)
    } else if action == "edit" {
      rc = cmd_edit_one(f, remove_list, clear_msg, clear_meta, clear_attach, raw_flag, obf_flag, compress_flag)
    } else if action == "extract" {
      rc = cmd_extract_one(f, extract_target)
    }
    if rc != 0 and final_status == 0 {
      final_status = rc
    }
  }
}
exit(final_status)
