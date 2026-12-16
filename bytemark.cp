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
#
# P3 additions need C+ >= 1.7.2 (built with OpenSSL):
#   * --encrypt stores the payload with a third trailer magic,
#     bytemark_ENC_V3:, using AES-256-GCM. The key comes from PBKDF2-HMAC-
#     SHA256 (600,000 iterations, random 16-byte salt) over a passphrase from
#     --passphrase-file, --passphrase, or BYTEMARK_PASSPHRASE.
#   * --sign attaches an Ed25519 signature (_signature/_public_key fields)
#     over the file bytes before the trailer plus the payload JSON, so any
#     change to either one is detected. --keygen creates a key pair.
#
# --stego (P4) instead embeds bits in carrier-byte LSBs (24/32-bit BMP
# pixel data or PCM WAV samples). The file size never changes and there is
# no trailer or magic to find. A passphrase is mandatory: it seeds the bit
# positions and the AES-256-GCM key, so a wrong passphrase looks exactly
# like a clean file. This hides payloads from casual inspection only; it
# is fragile (any re-encode destroys it) and the original LSBs are lost
# when a payload is stripped.

import "fs"
import "shell"
import "process"
import "json"
import "text"
import "datetime"
import "crypto"
import "regex"
import "compression_native"

let VERSION_STR = "1.4.0"
let MAGIC_OBF = "bytemark_OBF_V2:"
let MAGIC_RAW = "bytemark_RAW_V2:"
let MAGIC_ENC = "bytemark_ENC_V3:"
let ENC_ITERATIONS = 600000
let ENC_AAD = "bytemark-enc-v3"
let SIG_DOMAIN = "bytemark-sig-v1"
let STEGO_AAD = "bytemark-stego-v1"
let STEGO_BOOT_BYTES = 48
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
let opt_passphrase = nil
let opt_passphrase_file = nil
let opt_encrypt = false
let opt_stego = false
let opt_sign = false
let opt_private_key = nil
let opt_trusted_key = nil
let trusted_key_hex = nil
let _pass_resolved = false
let _pass_value = nil
let _pass_error = ""
let _skip_decrypt = false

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

let _crypto_error = ""
let _stego_error = ""

fn _is_hex_len(s, n) {
  if len(s) != n {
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

fn _strip_trailing_newline(s) {
  if len(s) > 0 and substr(s, len(s) - 1, 1) == "\n" {
    s = substr(s, 0, len(s) - 1)
  }
  if len(s) > 0 and substr(s, len(s) - 1, 1) == "\r" {
    s = substr(s, 0, len(s) - 1)
  }
  return s
}

# Passphrase source, in priority order: --passphrase-file, --passphrase,
# then the BYTEMARK_PASSPHRASE environment variable. Resolved once.
fn _resolve_passphrase() {
  if _pass_resolved {
    return _pass_value
  }
  _pass_resolved = true
  _pass_value = nil
  _pass_error = ""
  if opt_passphrase_file != nil {
    if not fs.exists(opt_passphrase_file) or not fs.is_file(opt_passphrase_file) {
      _pass_error = "passphrase file '" + opt_passphrase_file + "' not found"
      return nil
    }
    let raw = nil
    try {
      raw = fs.read(opt_passphrase_file)
    } catch e {
      _pass_error = "passphrase file '" + opt_passphrase_file + "' could not be read: " + str(e)
      return nil
    }
    let v = _strip_trailing_newline(raw)
    if v == "" {
      _pass_error = "passphrase file '" + opt_passphrase_file + "' is empty"
      return nil
    }
    _pass_value = v
    return _pass_value
  }
  if opt_passphrase != nil {
    if opt_passphrase == "" {
      _pass_error = "--passphrase must not be empty"
      return nil
    }
    _warn("--passphrase is visible in the process list; prefer --passphrase-file or BYTEMARK_PASSPHRASE.")
    _pass_value = opt_passphrase
    return _pass_value
  }
  let env_pass = _getenv("BYTEMARK_PASSPHRASE")
  if env_pass != nil and env_pass != "" {
    _pass_value = env_pass
  }
  return _pass_value
}

fn _be32(n) {
  return chr((n / 16777216) % 256) + chr((n / 65536) % 256) + chr((n / 256) % 256) + chr(n % 256)
}

fn _parse_be32(s) {
  return ord(substr(s, 0, 1)) * 16777216 + ord(substr(s, 1, 1)) * 65536 + ord(substr(s, 2, 1)) * 256 + ord(substr(s, 3, 1))
}

fn _derive_key_hex(passphrase, salt, iterations) {
  _crypto_error = ""
  let derived = nil
  try {
    derived = crypto.pbkdf2(passphrase, salt, iterations, 32)
  } catch e {
    _crypto_error = "key derivation needs C+ >= 1.7.2 built with OpenSSL (" + str(e) + ")"
    return nil
  }
  if derived == nil {
    _crypto_error = "key derivation failed"
    return nil
  }
  return derived
}

# Envelope: base64( salt16 || nonce12 || iterations-be32 || ciphertext || tag16 )
fn _encrypt_bytes(plain_bytes, passphrase) {
  _crypto_error = ""
  let salt = crypto.random_bytes(16)
  let nonce = crypto.random_bytes(12)
  let key_hex = _derive_key_hex(passphrase, salt, ENC_ITERATIONS)
  if key_hex == nil {
    return nil
  }
  let enc = nil
  try {
    enc = crypto.aes_gcm_encrypt(key_hex, crypto.hex_encode(nonce), plain_bytes, ENC_AAD)
  } catch e {
    _crypto_error = "encryption needs C+ >= 1.7.2 built with OpenSSL (" + str(e) + ")"
    return nil
  }
  if enc == nil {
    _crypto_error = "encryption failed"
    return nil
  }
  let envelope = salt + nonce + _be32(ENC_ITERATIONS) + crypto.hex_decode(enc["ciphertext"]) + crypto.hex_decode(enc["tag"])
  return crypto.base64_encode(envelope)
}

# Returns plaintext bytes, or nil with _crypto_error set ("auth_failed"
# when the passphrase is wrong or the ciphertext was tampered with).
fn _decrypt_body(body, passphrase) {
  _crypto_error = ""
  let raw = crypto.base64_decode(body)
  if raw == nil or len(raw) < 48 {
    _crypto_error = "encrypted payload is malformed"
    return nil
  }
  let salt = substr(raw, 0, 16)
  let nonce = substr(raw, 16, 12)
  let iterations = _parse_be32(substr(raw, 28, 4))
  if iterations < 1 or iterations > 5000000 {
    _crypto_error = "encrypted payload parameters are out of range"
    return nil
  }
  let ct = substr(raw, 32, len(raw) - 48)
  let tag = substr(raw, len(raw) - 16, 16)
  let key_hex = _derive_key_hex(passphrase, salt, iterations)
  if key_hex == nil {
    return nil
  }
  let plain = nil
  try {
    plain = crypto.aes_gcm_decrypt(key_hex, crypto.hex_encode(nonce), crypto.hex_encode(ct), crypto.hex_encode(tag), ENC_AAD)
  } catch e {
    _crypto_error = "decryption needs C+ >= 1.7.2 built with OpenSSL (" + str(e) + ")"
    return nil
  }
  if plain == nil {
    _crypto_error = "auth_failed"
    return nil
  }
  return plain
}

fn _read_key_file(path, what) {
  _crypto_error = ""
  if not fs.exists(path) or not fs.is_file(path) {
    _crypto_error = what + " file '" + path + "' not found"
    return nil
  }
  let raw = nil
  try {
    raw = fs.read(path)
  } catch e {
    _crypto_error = what + " file '" + path + "' could not be read: " + str(e)
    return nil
  }
  let v = _lower_ascii(text.trim(raw))
  if not _is_hex_len(v, 64) {
    _crypto_error = what + " file '" + path + "' must contain 64 hex characters (32 bytes)"
    return nil
  }
  return v
}

fn _make_sign_context(filepath, prefix_len) {
  _build_error = ""
  if opt_private_key == nil {
    _build_error = "--sign requires --private-key <file>"
    return nil
  }
  let priv = _read_key_file(opt_private_key, "private key")
  if priv == nil {
    _build_error = _crypto_error
    return nil
  }
  if prefix_len > MAX_ATOMIC_BYTES {
    _build_error = "--sign supports files up to 64 MiB (the part before the trailer is too large)"
    return nil
  }
  let pub = nil
  try {
    pub = crypto.ed25519_public_key(priv)
  } catch e {
    _build_error = "signing needs C+ >= 1.7.2 built with OpenSSL (" + str(e) + ")"
    return nil
  }
  let prefix_hash = crypto.sha256(fs.read_range(filepath, 0, prefix_len))
  return {"prefix_hash": prefix_hash, "private": priv, "public": pub}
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
  if text.starts_with(head, "BM") {
    return "bmp"
  }
  if text.starts_with(head, crypto.hex_decode("52494646")) and len(head) >= 12 and substr(head, 8, 4) == "WAVE" {
    return "wav"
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
  if fmt == "bmp" { return "BMP" }
  if fmt == "wav" { return "WAV" }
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
  } else if code == "encrypted" {
    return "trailer is passphrase-encrypted (supply --passphrase, --passphrase-file, or BYTEMARK_PASSPHRASE)"
  } else if code == "auth_failed" {
    return "encrypted trailer authentication failed (wrong passphrase or tampered payload)"
  } else if code == "signature_invalid" {
    return "Ed25519 signature does not match the file contents and payload"
  } else if code == "unsupported" {
    return "trailer needs a newer C+ (see detail)"
  } else if code == "stego_unsupported" {
    return "--stego supports BMP (24/32-bit) and WAV (PCM) carrier files only"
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
  if d["_signature"] != nil and type(d["_signature"]) != "string" {
    return "field '_signature' is not a string"
  }
  if d["_public_key"] != nil and type(d["_public_key"]) != "string" {
    return "field '_public_key' is not a string"
  }
  if d["_signature_alg"] != nil and type(d["_signature_alg"]) != "string" {
    return "field '_signature_alg' is not a string"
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
    "encrypted": false,
    "stego": false,
    "compressed": false,
    "signature": "absent",
    "signature_key": nil,
    "integrity": "corrupt",
    "error": "corrupt",
    "detail": detail
  }
}

# Extract a bytemark_OBF_V2 / bytemark_RAW_V2 / bytemark_ENC_V3 trailer.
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
  let is_enc = text.starts_with(footer, MAGIC_ENC)
  if not is_obf and not is_raw and not is_enc {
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
    "encrypted": is_enc,
    "stego": false,
    "compressed": false,
    "signature": "absent",
    "signature_key": nil,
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
  if is_enc {
    if _skip_decrypt {
      _trailer_error = "encrypted"
      let skipped = _corrupt_info(offset, FOOTER_LEN + payload_len, false, "encrypted trailer (decryption skipped)")
      skipped["error"] = "encrypted"
      skipped["encrypted"] = true
      skipped["integrity"] = "encrypted"
      return skipped
    }
    let pass = _resolve_passphrase()
    if pass == nil {
      _trailer_error = "encrypted"
      let detail0 = _pass_error
      if detail0 == "" {
        detail0 = "no passphrase supplied (use --passphrase, --passphrase-file, or BYTEMARK_PASSPHRASE)"
      }
      let locked = _corrupt_info(offset, FOOTER_LEN + payload_len, false, detail0)
      locked["error"] = "encrypted"
      locked["encrypted"] = true
      locked["integrity"] = "encrypted"
      return locked
    }
    let plain = _decrypt_body(stored_payload, pass)
    if plain == nil {
      let bad_enc = _corrupt_info(offset, FOOTER_LEN + payload_len, false, _crypto_error)
      bad_enc["encrypted"] = true
      if _crypto_error == "auth_failed" {
        _trailer_error = "auth_failed"
        bad_enc["error"] = "auth_failed"
        bad_enc["detail"] = "wrong passphrase or tampered encrypted payload"
      } else if text.starts_with(_crypto_error, "decryption needs") or text.starts_with(_crypto_error, "key derivation needs") {
        _trailer_error = "unsupported"
        bad_enc["error"] = "unsupported"
      } else {
        _trailer_error = "corrupt"
      }
      return bad_enc
    }
    raw_json = plain
    info["integrity"] = "ok"
  }
  # Raw payloads are plain JSON. Current ByteMark adds a "_checksum" field
  # (verified after parsing below); legacy raw payloads without the field
  # are accepted unchecked.
  # Obfuscated/encrypted compression: zlib streams start with 0x78, JSON with '{'.
  if not is_raw and len(raw_json) > 0 and ord(substr(raw_json, 0, 1)) == 120 {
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
    bad["encrypted"] = info["encrypted"]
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
  # Ed25519 signature, when present, covers the file bytes before the
  # trailer plus the payload JSON without the signature/checksum fields.
  if parsed["_signature"] != nil {
    if not _is_hex_len(_lower_ascii(str(parsed["_signature"])), 128) or parsed["_public_key"] == nil or not _is_hex_len(_lower_ascii(str(parsed["_public_key"])), 64) {
      _trailer_error = "corrupt"
      let bad_sig0 = _corrupt_info(offset, FOOTER_LEN + payload_len, is_obf, "signature fields are malformed")
      bad_sig0["encrypted"] = info["encrypted"]
      bad_sig0["signature"] = "invalid"
      return bad_sig0
    }
    if _skip_decrypt {
      info["signature"] = "unverified"
      info["signature_key"] = _lower_ascii(str(parsed["_public_key"]))
    } else if offset > MAX_ATOMIC_BYTES {
      _trailer_error = "corrupt"
      let bad_sig1 = _corrupt_info(offset, FOOTER_LEN + payload_len, is_obf, "signed trailer cannot be verified (file prefix exceeds 64 MiB)")
      bad_sig1["encrypted"] = info["encrypted"]
      bad_sig1["signature"] = "unverifiable"
      return bad_sig1
    } else {
      let pub_key = trusted_key_hex != nil and trusted_key_hex or _lower_ascii(str(parsed["_public_key"]))
      let stripped_sig = {}
      for k in keys(parsed) {
        if k != "_signature" and k != "_public_key" and k != "_signature_alg" and k != "_checksum" {
          stripped_sig[k] = parsed[k]
        }
      }
      let signed_data = SIG_DOMAIN + "\n" + crypto.sha256(fs.read_range(filepath, 0, offset)) + "\n" + json.stringify(stripped_sig)
      let sig_ok = nil
      try {
        sig_ok = crypto.ed25519_verify(pub_key, signed_data, _lower_ascii(str(parsed["_signature"])))
      } catch e {
        _trailer_error = "unsupported"
        let bad_sig2 = _corrupt_info(offset, FOOTER_LEN + payload_len, is_obf, "signature verification needs C+ >= 1.7.2 built with OpenSSL (" + str(e) + ")")
        bad_sig2["error"] = "unsupported"
        bad_sig2["encrypted"] = info["encrypted"]
        bad_sig2["signature"] = "unverifiable"
        bad_sig2["signature_key"] = pub_key
        return bad_sig2
      }
      if sig_ok != true {
        _trailer_error = "signature_invalid"
        let bad_sig3 = _corrupt_info(offset, FOOTER_LEN + payload_len, is_obf, "Ed25519 signature does not match the file contents and payload")
        bad_sig3["error"] = "signature_invalid"
        bad_sig3["encrypted"] = info["encrypted"]
        bad_sig3["compressed"] = info["compressed"]
        bad_sig3["signature"] = "invalid"
        bad_sig3["signature_key"] = pub_key
        return bad_sig3
      }
      info["signature"] = trusted_key_hex != nil and "valid_trusted" or "valid_embedded"
      info["signature_key"] = pub_key
    }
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
  if not text.starts_with(footer, MAGIC_OBF) and not text.starts_with(footer, MAGIC_RAW) and not text.starts_with(footer, MAGIC_ENC) {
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

# Encode a payload object into a full trailer string. mode is "raw",
# "obfuscated", or "encrypted". sign_ctx (or nil) comes from
# _make_sign_context. Returns a dictionary
# {"trailer": ..., "compressed": bool, "mode": ...} or nil with
# _build_error set.
fn _encode_payload(payload_obj, mode, compress_flag, sign_ctx) {
  _build_error = ""
  let raw_mode = mode == "raw"
  let enc_mode = mode == "encrypted"
  if compress_flag and raw_mode {
    _build_error = "--compress cannot be combined with --raw"
    return nil
  }
  # Signing covers the plain payload JSON before any signature fields are
  # added; the signature fields are then appended to the signed object.
  let signed_obj = payload_obj
  if sign_ctx != nil {
    let plain_base = json.stringify(payload_obj)
    let sig_data = SIG_DOMAIN + "\n" + sign_ctx["prefix_hash"] + "\n" + plain_base
    let sig = nil
    try {
      sig = crypto.ed25519_sign(sign_ctx["private"], sig_data)
    } catch e {
      _build_error = "signing needs C+ >= 1.7.2 built with OpenSSL (" + str(e) + ")"
      return nil
    }
    if sig == nil {
      _build_error = "signing failed"
      return nil
    }
    signed_obj = {}
    for k in keys(payload_obj) {
      signed_obj[k] = payload_obj[k]
    }
    signed_obj["_signature_alg"] = "ed25519"
    signed_obj["_signature"] = sig
    signed_obj["_public_key"] = sign_ctx["public"]
  }
  let plain_json = json.stringify(signed_obj)
  let data_bytes = plain_json
  let compressed = false
  if compress_flag {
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
    let obj2 = {"_checksum": substr(crypto.sha256(plain_json), 0, 16)}
    for k in keys(signed_obj) {
      obj2[k] = signed_obj[k]
    }
    body = json.stringify(obj2)
    magic = MAGIC_RAW
  } else if enc_mode {
    let pass = _resolve_passphrase()
    if pass == nil {
      _build_error = _pass_error
      if _build_error == "" {
        _build_error = "no passphrase supplied (use --passphrase, --passphrase-file, or BYTEMARK_PASSPHRASE)"
      }
      return nil
    }
    body = _encrypt_bytes(data_bytes, pass)
    if body == nil {
      _build_error = _crypto_error
      return nil
    }
    magic = MAGIC_ENC
  } else {
    body = obfuscate_payload(data_bytes)
    magic = MAGIC_OBF
  }
  if len(body) > MAX_BODY_BYTES {
    _build_error = "payload is too large for the trailer length field"
    return nil
  }
  return {"trailer": body + magic + pad8(len(body)), "compressed": compressed, "mode": mode}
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
    "encrypted": false,
    "stego": false,
    "compressed": false,
    "signature": "absent",
    "signature_key": nil,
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
  if opt_stego {
    return _extract_stego(filepath)
  }
  if opt_sidecar {
    return _load_sidecar(_resolve_sidecar_path(filepath))
  }
  return extract_trailer(filepath)
}

# ---- steganographic LSB carrier (--stego) -------------------------------------
#
# Bits are embedded in the least significant bit of carrier bytes (BMP
# pixel array or WAV PCM data), in a pseudorandom stride order derived
# from the passphrase and immutable header bytes. The first 48 embedded
# bytes are a whitened bootstrap (check bytes, version/flags, payload
# length, iterations, salt, nonce); the encrypted payload follows. A
# wrong passphrase fails the bootstrap check and looks like a clean file.

fn _parse_le16(s) {
  return ord(substr(s, 0, 1)) + ord(substr(s, 1, 1)) * 256
}

fn _parse_le32(s) {
  return ord(substr(s, 0, 1)) + ord(substr(s, 1, 1)) * 256 + ord(substr(s, 2, 1)) * 65536 + ord(substr(s, 3, 1)) * 16777216
}

fn _gcd(a, b) {
  while b != 0 {
    let t = a % b
    a = b
    b = t
  }
  return a
}

fn _u32_from_hash(hexstr) {
  return _parse_be32(crypto.hex_decode(substr(hexstr, 0, 8)))
}

fn _floor_div8(n) {
  return (n - n % 8) / 8
}

fn _xor_with_seed(data, seed) {
  let total = len(data)
  let out = ""
  let counter = 0
  let offset = 0
  while offset < total {
    let key_bytes = crypto.hex_decode(crypto.sha256(seed + ":" + str(counter)))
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

fn _stego_carrier(host) {
  _stego_error = ""
  let n = len(host)
  if n >= 54 and substr(host, 0, 2) == "BM" {
    let dib = _parse_le32(substr(host, 14, 4))
    if dib < 40 {
      _stego_error = "BMP header is not a BITMAPINFOHEADER or newer"
      return nil
    }
    let planes = _parse_le16(substr(host, 26, 2))
    let bpp = _parse_le16(substr(host, 28, 2))
    let comp = _parse_le32(substr(host, 30, 4))
    if planes != 1 or comp != 0 {
      _stego_error = "only uncompressed BMP files are supported carriers"
      return nil
    }
    if bpp != 24 and bpp != 32 {
      _stego_error = "--stego supports 24/32-bit BMP files only (found " + str(bpp) + "-bit)"
      return nil
    }
    let offbits = _parse_le32(substr(host, 10, 4))
    if offbits < 54 or offbits >= n {
      _stego_error = "BMP pixel data offset is outside the file"
      return nil
    }
    return {"format": "BMP", "offset": offbits, "length": n - offbits}
  }
  if n >= 12 and substr(host, 0, 4) == "RIFF" and substr(host, 8, 4) == "WAVE" {
    let pos = 12
    let fmt_ok = false
    while pos + 8 <= n {
      let cid = substr(host, pos, 4)
      let csize = _parse_le32(substr(host, pos + 4, 4))
      let cstart = pos + 8
      if csize < 0 or cstart + csize > n {
        _stego_error = "WAV chunk '" + cid + "' extends past the end of the file"
        return nil
      }
      if cid == "fmt " {
        if csize < 16 {
          _stego_error = "WAV fmt chunk is too small"
          return nil
        }
        let afmt = _parse_le16(substr(host, cstart, 2))
        let bits = _parse_le16(substr(host, cstart + 14, 2))
        if afmt != 1 {
          _stego_error = "--stego supports PCM WAV files only"
          return nil
        }
        if bits != 8 and bits != 16 and bits != 24 and bits != 32 {
          _stego_error = "--stego supports 8/16/24/32-bit PCM WAV files only (found " + str(bits) + "-bit)"
          return nil
        }
        fmt_ok = true
      } else if cid == "data" {
        if not fmt_ok {
          _stego_error = "WAV data chunk appears before the fmt chunk"
          return nil
        }
        return {"format": "WAV", "offset": cstart, "length": csize}
      }
      pos = cstart + csize + csize % 2
    }
    _stego_error = "no WAV data chunk found"
    return nil
  }
  _stego_error = "not a BMP or WAV carrier file"
  return nil
}

fn _stego_sequence(host, carrier, passphrase) {
  let cap = carrier["length"]
  let seed = "bytemark-stego-v1\n" + passphrase + "\n" + str(cap) + "\n" + crypto.sha256(substr(host, 0, carrier["offset"]))
  let start = _u32_from_hash(crypto.sha256(seed + "\nstart")) % cap
  let step = _u32_from_hash(crypto.sha256(seed + "\nstep")) % cap
  let st = step
  if st == 0 {
    st = 1
  }
  while _gcd(st, cap) != 1 {
    st += 1
    if st >= cap {
      st = 1
    }
  }
  return {"start": start, "step": st, "capacity": cap}
}

fn _stego_read_bits(host, carrier, seq, first_bit, bit_count) {
  let out = ""
  let acc = 0
  let have = 0
  let pos = (seq["start"] + first_bit * seq["step"]) % seq["capacity"]
  let k = 0
  while k < bit_count {
    let bit = ord(substr(host, carrier["offset"] + pos, 1)) % 2
    acc = acc * 2 + bit
    have += 1
    if have == 8 {
      out += chr(acc)
      acc = 0
      have = 0
    }
    pos += seq["step"]
    if pos >= seq["capacity"] {
      pos -= seq["capacity"]
    }
    k += 1
  }
  return out
}

fn _stego_fill_bits(host, carrier, seq, first_bit, bit_count, bits_bytes, changes) {
  let pos = (seq["start"] + first_bit * seq["step"]) % seq["capacity"]
  let byte_idx = 0
  let divisor = 128
  let curbyte = 0
  if bit_count > 0 {
    curbyte = ord(substr(bits_bytes, 0, 1))
  }
  let k = 0
  while k < bit_count {
    let bit = (curbyte / divisor) % 2
    let at = carrier["offset"] + pos
    let v = ord(substr(host, at, 1))
    changes[str(pos)] = chr(v - v % 2 + bit)
    pos += seq["step"]
    if pos >= seq["capacity"] {
      pos -= seq["capacity"]
    }
    divisor /= 2
    if divisor == 0 {
      divisor = 128
      byte_idx += 1
      if byte_idx < len(bits_bytes) {
        curbyte = ord(substr(bits_bytes, byte_idx, 1))
      }
    }
    k += 1
  }
  return changes
}

fn _stego_apply_changes(host, carrier, changes) {
  let out = ""
  let last = 0
  let rel = 0
  while rel < carrier["length"] {
    let nv = changes[str(rel)]
    if nv != nil {
      let at = carrier["offset"] + rel
      out += substr(host, last, at - last)
      out += nv
      last = at + 1
    }
    rel += 1
  }
  out += substr(host, last, len(host) - last)
  return out
}

fn _stego_check(passphrase) {
  return crypto.hex_decode(substr(crypto.sha256("bytemark-stego-v1-check\n" + passphrase), 0, 16))
}

fn _stego_read_bootstrap(host, carrier, passphrase) {
  _stego_error = ""
  if carrier["length"] < STEGO_BOOT_BYTES * 8 {
    return nil
  }
  let seq = _stego_sequence(host, carrier, passphrase)
  let enc = _stego_read_bits(host, carrier, seq, 0, STEGO_BOOT_BYTES * 8)
  let plain = _xor_with_seed(enc, "bytemark-stego-v1-bootstrap\n" + passphrase)
  if substr(plain, 0, 8) != _stego_check(passphrase) {
    return nil
  }
  return {
    "seq": seq,
    "version": ord(substr(plain, 8, 1)),
    "flags": ord(substr(plain, 9, 1)),
    "payload_len": _parse_be32(substr(plain, 10, 4)),
    "iterations": _parse_be32(substr(plain, 14, 4)),
    "salt": substr(plain, 18, 16),
    "nonce": substr(plain, 34, 12)
  }
}

fn _stego_encrypt_raw(plain_bytes, passphrase, salt, nonce, iterations) {
  _crypto_error = ""
  let key_hex = _derive_key_hex(passphrase, salt, iterations)
  if key_hex == nil {
    return nil
  }
  let enc = nil
  try {
    enc = crypto.aes_gcm_encrypt(key_hex, crypto.hex_encode(nonce), plain_bytes, STEGO_AAD)
  } catch e {
    _crypto_error = "encryption needs C+ >= 1.7.2 built with OpenSSL (" + str(e) + ")"
    return nil
  }
  if enc == nil {
    _crypto_error = "encryption failed"
    return nil
  }
  return crypto.hex_decode(enc["ciphertext"]) + crypto.hex_decode(enc["tag"])
}

fn _stego_decrypt_raw(blob, passphrase, salt, nonce, iterations) {
  _crypto_error = ""
  if len(blob) < 16 {
    _crypto_error = "steganographic payload is malformed"
    return nil
  }
  let key_hex = _derive_key_hex(passphrase, salt, iterations)
  if key_hex == nil {
    return nil
  }
  let plain = nil
  try {
    plain = crypto.aes_gcm_decrypt(key_hex, crypto.hex_encode(nonce), crypto.hex_encode(substr(blob, 0, len(blob) - 16)), crypto.hex_encode(substr(blob, len(blob) - 16, 16)), STEGO_AAD)
  } catch e {
    _crypto_error = "decryption needs C+ >= 1.7.2 built with OpenSSL (" + str(e) + ")"
    return nil
  }
  if plain == nil {
    _crypto_error = "auth_failed"
    return nil
  }
  return plain
}

fn _stego_plain_bytes(payload_obj) {
  let plain = json.stringify(payload_obj)
  let packed = nil
  try {
    packed = compression_native.zlib_compress(plain)
  } catch e {
    packed = nil
  }
  if packed != nil and len(packed) > 0 {
    return {"bytes": packed, "compressed": true}
  }
  return {"bytes": plain, "compressed": false}
}

fn _stego_encode_host(host, carrier, payload_obj, passphrase) {
  _build_error = ""
  let cap = carrier["length"]
  let payload = _stego_plain_bytes(payload_obj)
  let salt = crypto.random_bytes(16)
  let nonce = crypto.random_bytes(12)
  let cttag = _stego_encrypt_raw(payload["bytes"], passphrase, salt, nonce, ENC_ITERATIONS)
  if cttag == nil {
    _build_error = _crypto_error
    return nil
  }
  let boot = _stego_check(passphrase) + chr(1) + chr(payload["compressed"] and 1 or 0) + _be32(len(cttag)) + _be32(ENC_ITERATIONS) + salt + nonce + chr(0) + chr(0)
  let blob = _xor_with_seed(boot, "bytemark-stego-v1-bootstrap\n" + passphrase) + cttag
  if len(blob) * 8 > cap {
    _build_error = "steganographic payload needs " + str(len(blob)) + " carrier bytes but only " + str(_floor_div8(cap)) + " are available in this " + carrier["format"] + " file (capacity is carrier bytes / 8)"
    return nil
  }
  let seq = _stego_sequence(host, carrier, passphrase)
  let changes = {}
  let oldboot = _stego_read_bootstrap(host, carrier, passphrase)
  if oldboot != nil {
    let oldbits = STEGO_BOOT_BYTES * 8 + oldboot["payload_len"] * 8
    if oldbits <= cap {
      _stego_fill_bits(host, carrier, seq, 0, oldbits, crypto.random_bytes((oldbits + 7) / 8), changes)
    }
  }
  _stego_fill_bits(host, carrier, seq, 0, len(blob) * 8, blob, changes)
  return {"host": _stego_apply_changes(host, carrier, changes), "embedded_bytes": len(blob), "compressed": payload["compressed"], "capacity_bytes": _floor_div8(cap)}
}

fn _stego_strip_host(host, carrier, passphrase) {
  _stego_error = ""
  let boot = _stego_read_bootstrap(host, carrier, passphrase)
  if boot == nil {
    return nil
  }
  let bits = STEGO_BOOT_BYTES * 8 + boot["payload_len"] * 8
  if bits > carrier["length"] {
    _stego_error = "steganographic payload length exceeds the carrier capacity"
    return nil
  }
  let changes = {}
  _stego_fill_bits(host, carrier, boot["seq"], 0, bits, crypto.random_bytes((bits + 7) / 8), changes)
  return {"host": _stego_apply_changes(host, carrier, changes), "embedded_bytes": STEGO_BOOT_BYTES + boot["payload_len"]}
}

fn _stego_bad_info(carrier, total_bytes, detail, code) {
  let info = _corrupt_info(carrier["offset"], total_bytes, false, detail)
  info["stego"] = true
  info["encrypted"] = true
  info["carrier"] = carrier["format"]
  info["capacity_bytes"] = _floor_div8(carrier["length"])
  info["payload_bytes"] = total_bytes
  if code != nil {
    info["error"] = code
  }
  return info
}

fn _stego_decode_host(host, carrier, passphrase) {
  _trailer_error = ""
  let boot = _stego_read_bootstrap(host, carrier, passphrase)
  if boot == nil {
    _trailer_error = "not_found"
    return nil
  }
  let total = STEGO_BOOT_BYTES + boot["payload_len"]
  if boot["version"] != 1 {
    _trailer_error = "unsupported"
    return _stego_bad_info(carrier, total, "unsupported steganographic payload version " + str(boot["version"]), "unsupported")
  }
  if boot["iterations"] < 1 or boot["iterations"] > 5000000 {
    _trailer_error = "corrupt"
    return _stego_bad_info(carrier, total, "steganographic payload parameters are out of range", "corrupt")
  }
  if total * 8 > carrier["length"] {
    _trailer_error = "corrupt"
    return _stego_bad_info(carrier, total, "steganographic payload length exceeds the carrier capacity", "corrupt")
  }
  let seq = boot["seq"]
  let blob = _stego_read_bits(host, carrier, seq, STEGO_BOOT_BYTES * 8, boot["payload_len"] * 8)
  let plain = _stego_decrypt_raw(blob, passphrase, boot["salt"], boot["nonce"], boot["iterations"])
  let compressed = boot["flags"] % 2 == 1
  if plain == nil {
    let info = _stego_bad_info(carrier, total, _crypto_error, "corrupt")
    info["compressed"] = compressed
    if _crypto_error == "auth_failed" {
      _trailer_error = "auth_failed"
      info["error"] = "auth_failed"
      info["detail"] = "steganographic payload authentication failed (tampered carrier bits)"
    } else if text.starts_with(_crypto_error, "decryption needs") or text.starts_with(_crypto_error, "key derivation needs") {
      _trailer_error = "unsupported"
      info["error"] = "unsupported"
    } else {
      _trailer_error = "corrupt"
    }
    return info
  }
  let raw_json = plain
  if compressed {
    let decoded = nil
    try {
      decoded = compression_native.zlib_decompress(raw_json)
    } catch e {
      decoded = nil
    }
    if decoded == nil or len(decoded) == 0 or substr(decoded, 0, 1) != "{" {
      _trailer_error = "corrupt"
      let badz = _stego_bad_info(carrier, total, "compressed steganographic payload could not be decompressed", "corrupt")
      badz["compressed"] = true
      return badz
    }
    raw_json = decoded
  }
  let parsed = nil
  try {
    parsed = json.parse(raw_json)
  } catch e {
    _trailer_error = "corrupt"
    return _stego_bad_info(carrier, total, "steganographic payload is not valid JSON", "corrupt")
  }
  let shape_error = _validate_payload(parsed)
  if shape_error != nil {
    _trailer_error = "invalid_shape"
    let bads = _stego_bad_info(carrier, total, shape_error, "invalid_shape")
    bads["compressed"] = compressed
    return bads
  }
  _trailer_error = "ok"
  return {
    "data": parsed,
    "offset": carrier["offset"],
    "total_trailer_bytes": total,
    "obfuscated": false,
    "encrypted": true,
    "stego": true,
    "compressed": compressed,
    "signature": "absent",
    "signature_key": nil,
    "integrity": "ok",
    "carrier": carrier["format"],
    "capacity_bytes": _floor_div8(carrier["length"]),
    "payload_bytes": total
  }
}

fn _extract_stego(filepath) {
  _trailer_error = ""
  let total_size = fs.size(filepath)
  if total_size == nil {
    _trailer_error = "not_found"
    return nil
  }
  if total_size > MAX_ATOMIC_BYTES {
    _trailer_error = "too_large"
    let big = _corrupt_info(0, total_size, false, "carrier file exceeds the 64 MiB read limit")
    big["error"] = "too_large"
    big["stego"] = true
    big["encrypted"] = true
    return big
  }
  let host = nil
  try {
    host = fs.read(filepath)
  } catch e {
    _trailer_error = "corrupt"
    return nil
  }
  let carrier = _stego_carrier(host)
  if carrier == nil {
    _trailer_error = "stego_unsupported"
    return nil
  }
  let passphrase = _resolve_passphrase()
  if passphrase == nil {
    _trailer_error = "encrypted"
    return nil
  }
  return _stego_decode_host(host, carrier, passphrase)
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
  if opt_stego {
    return "Supply the passphrase with --passphrase-file or BYTEMARK_PASSPHRASE, or remove the payload with --stego --strip-meta."
  }
  if opt_sidecar {
    return "Fix the sidecar file, or remove it and inject again."
  }
  return "Run --strip-meta to remove the damaged trailer, then inject again."
}

fn _mode_preserved(existing, raw_flag, obf_flag, enc_flag) {
  if enc_flag {
    return "encrypted"
  }
  if raw_flag {
    return "raw"
  }
  if obf_flag {
    return "obfuscated"
  }
  if existing != nil and existing["error"] == nil {
    if existing["encrypted"] == true {
      return "encrypted"
    }
    return existing["obfuscated"] and "obfuscated" or "raw"
  }
  return "obfuscated"
}

fn _compress_preserved(existing, compress_flag, mode) {
  if compress_flag {
    return true
  }
  if mode != "raw" and existing != nil and existing["error"] == nil and existing["compressed"] == true {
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

fn _trailer_label(mode, compressed) {
  if mode == "raw" {
    return "Raw, plain JSON"
  }
  if mode == "encrypted" {
    if compressed {
      return "Encrypted (AES-256-GCM), zlib-compressed"
    }
    return "Encrypted (AES-256-GCM, passphrase)"
  }
  if compressed {
    return "Obfuscated, zlib-compressed"
  }
  return "Obfuscated"
}

# ---- inject -------------------------------------------------------------------

fn _write_whole_file(orig, dest, bytes) {
  let mt = _safe_mtime(orig)
  if dest == orig and opt_backup {
    _backup_file(orig)
  }
  fs.write_atomic(dest, bytes)
  _restore_mtime(dest, mt)
  return true
}

fn _cmd_inject_stego(filepath, msg_input, meta_pairs, attach_paths, remove_keys, clear_msg, clear_meta, clear_attach) {
  if msg_input == nil and len(meta_pairs) == 0 and len(attach_paths) == 0 and len(remove_keys) == 0 and not clear_msg and not clear_meta and not clear_attach {
    _fail("nothing to inject: pass --msg, --msg-file, --meta, --attach, --remove, or a --clear-* flag")
    return 1
  }
  let passphrase = _resolve_passphrase()
  if passphrase == nil {
    _fail(_pass_error != "" and _pass_error or "no passphrase supplied (use --passphrase, --passphrase-file, or BYTEMARK_PASSPHRASE); --stego requires one")
    return 1
  }
  let existing = extract_trailer(filepath)
  let scan_error = _trailer_error
  if (existing != nil or scan_error != "not_found") and not force_mode {
    _fail("'" + filepath + "' already has a ByteMark trailer; strip it first, or pass --force to discard it and embed steganographically instead")
    return 1
  }
  let host = nil
  try {
    host = fs.read(filepath)
  } catch e {
    _fail("could not read '" + filepath + "': " + str(e))
    return 1
  }
  if existing != nil and existing["offset"] != nil and existing["offset"] < len(host) {
    _warn("discarding the existing trailer in '" + filepath + "' (--force); the steganographic payload starts from the clean carrier bytes.")
    host = substr(host, 0, existing["offset"])
  }
  let carrier = _stego_carrier(host)
  if carrier == nil {
    _fail(_stego_error + " in '" + filepath + "'")
    return 1
  }
  let payload = _empty_payload()
  let info = _stego_decode_host(host, carrier, passphrase)
  if info != nil {
    if info["error"] != nil {
      if not force_mode {
        _fail("existing steganographic payload in '" + filepath + "' is unreadable: " + info["detail"])
        return 1
      }
      _warn("existing steganographic payload is unreadable (" + info["detail"] + "); it will be overwritten.")
    } else {
      payload = _payload_from_data(info["data"])
    }
  }
  let applied = false
  try {
    applied = _apply_edits(payload, msg_input, meta_pairs, attach_paths, remove_keys, clear_msg, clear_meta, clear_attach)
  } catch e {
    _fail(str(e))
    return 1
  }
  if not applied {
    _fail(_build_error)
    return 1
  }
  let dest = _dest_for(filepath)
  let payload_obj = _payload_object(payload)
  if opt_dry_run {
    let plain_est = _stego_plain_bytes(payload_obj)
    let est = STEGO_BOOT_BYTES + len(plain_est["bytes"]) + 16
    let cap_bytes = _floor_div8(carrier["length"])
    if est > cap_bytes {
      _fail("steganographic payload needs " + str(est) + " carrier bytes but only " + str(cap_bytes) + " are available in this " + carrier["format"] + " file (capacity is carrier bytes / 8)")
      return 1
    }
    print("[dry-run] would embed a " + str(est) + "-byte payload in '" + dest + "' (steganographic LSB, " + carrier["format"] + " carrier, file size unchanged)")
    if opt_json {
      print(json.stringify({"file": dest, "status": "dry-run", "action": "inject", "mode": "stego-lsb", "carrier": carrier["format"], "encrypted": true, "compressed": plain_est["compressed"], "payload_bytes": est, "capacity_bytes": cap_bytes}))
    }
    return 0
  }
  let encoded = _stego_encode_host(host, carrier, payload_obj, passphrase)
  if encoded == nil {
    _fail(_build_error)
    return 1
  }
  try {
    _write_whole_file(filepath, dest, encoded["host"])
  } catch e {
    _fail("could not write '" + dest + "': " + str(e))
    return 1
  }
  let action_name = info != nil and info["error"] == nil and "update" or "inject"
  if opt_json {
    print(json.stringify({"file": dest, "status": "ok", "action": action_name, "mode": "stego-lsb", "carrier": carrier["format"], "encrypted": true, "compressed": encoded["compressed"], "payload_bytes": encoded["embedded_bytes"], "capacity_bytes": encoded["capacity_bytes"]}))
  } else {
    _say(_paint("32", "✓") + " Metadata and message embedded in '" + dest + "' [Steganographic LSB (" + carrier["format"] + "), encrypted, file size unchanged].")
  }
  return 0
}

fn _cmd_edit_stego(filepath, remove_keys, clear_msg, clear_meta, clear_attach) {
  let passphrase = _resolve_passphrase()
  if passphrase == nil {
    _fail(_pass_error != "" and _pass_error or "no passphrase supplied (use --passphrase, --passphrase-file, or BYTEMARK_PASSPHRASE); --stego requires one")
    return 1
  }
  let existing = extract_trailer(filepath)
  if existing != nil or _trailer_error != "not_found" {
    _fail("'" + filepath + "' has a ByteMark trailer; remove it with --strip-meta (without --stego) before editing the steganographic payload")
    return 1
  }
  let host = nil
  try {
    host = fs.read(filepath)
  } catch e {
    _fail("could not read '" + filepath + "': " + str(e))
    return 1
  }
  let carrier = _stego_carrier(host)
  if carrier == nil {
    _fail(_stego_error + " in '" + filepath + "'")
    return 1
  }
  let info = _stego_decode_host(host, carrier, passphrase)
  if info == nil {
    if _trailer_error == "not_found" {
      _fail("no steganographic payload found in '" + filepath + "' (none embedded, or wrong passphrase)")
    } else {
      _fail(_trailer_message(_trailer_error) + " in '" + filepath + "'")
    }
    return 1
  }
  if info["error"] != nil {
    _fail("steganographic payload in '" + filepath + "' is unreadable: " + info["detail"])
    return 1
  }
  let payload = _payload_from_data(info["data"])
  let applied = false
  try {
    applied = _apply_edits(payload, nil, [], [], remove_keys, clear_msg, clear_meta, clear_attach)
  } catch e {
    _fail(str(e))
    return 1
  }
  if not applied {
    _fail(_build_error)
    return 1
  }
  let dest = _dest_for(filepath)
  let payload_obj = _payload_object(payload)
  if opt_dry_run {
    let plain_est = _stego_plain_bytes(payload_obj)
    let est = STEGO_BOOT_BYTES + len(plain_est["bytes"]) + 16
    let cap_bytes = _floor_div8(carrier["length"])
    if est > cap_bytes {
      _fail("steganographic payload needs " + str(est) + " carrier bytes but only " + str(cap_bytes) + " are available in this " + carrier["format"] + " file (capacity is carrier bytes / 8)")
      return 1
    }
    print("[dry-run] would rewrite the steganographic payload in '" + dest + "' (" + str(est) + " embedded bytes, " + carrier["format"] + " carrier, file size unchanged)")
    if opt_json {
      print(json.stringify({"file": dest, "status": "dry-run", "action": "edit", "mode": "stego-lsb", "carrier": carrier["format"], "encrypted": true, "compressed": plain_est["compressed"], "payload_bytes": est, "capacity_bytes": cap_bytes}))
    }
    return 0
  }
  let encoded = _stego_encode_host(host, carrier, payload_obj, passphrase)
  if encoded == nil {
    _fail(_build_error)
    return 1
  }
  try {
    _write_whole_file(filepath, dest, encoded["host"])
  } catch e {
    _fail("could not write '" + dest + "': " + str(e))
    return 1
  }
  if opt_json {
    print(json.stringify({"file": dest, "status": "ok", "action": "edit", "mode": "stego-lsb", "carrier": carrier["format"], "encrypted": true, "compressed": encoded["compressed"], "payload_bytes": encoded["embedded_bytes"], "capacity_bytes": encoded["capacity_bytes"]}))
  } else {
    _say(_paint("32", "✓") + " Updated metadata in '" + dest + "' [Steganographic LSB (" + carrier["format"] + "), encrypted, file size unchanged].")
  }
  return 0
}

fn cmd_inject_one(filepath, msg_input, meta_pairs, attach_paths, remove_keys, clear_msg, clear_meta, clear_attach, raw_flag, obf_flag, compress_flag, enc_flag) {
  if opt_stego {
    return _cmd_inject_stego(filepath, msg_input, meta_pairs, attach_paths, remove_keys, clear_msg, clear_meta, clear_attach)
  }
  if msg_input == nil and len(meta_pairs) == 0 and len(attach_paths) == 0 and len(remove_keys) == 0 and not clear_msg and not clear_meta and not clear_attach {
    _fail("nothing to inject: pass --msg, --msg-file, --meta, --attach, --remove, or a --clear-* flag")
    return 1
  }
  if opt_sidecar {
    if enc_flag or opt_sign {
      _fail("--encrypt and --sign are not supported with --sidecar; use a trailer instead")
      return 1
    }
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
      if existing["encrypted"] == true and not force_mode {
        _fail("existing trailer in '" + filepath + "' is encrypted and cannot be read: " + existing["detail"])
        process.write_err("       Supply the correct passphrase, or pass --force to discard it and start over.\n")
        return 1
      }
      _warn("existing trailer is unreadable (" + _trailer_message(existing["error"]) + "); it will be replaced.")
    } else {
      payload = _payload_from_data(existing["data"])
      if existing["signature"] == "valid_embedded" or existing["signature"] == "valid_trusted" {
        if not opt_sign {
          _warn("the existing Ed25519 signature does not cover the updated payload and will be removed (pass --sign --private-key to re-sign).")
        }
      }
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

  let mode = _mode_preserved(existing, raw_flag, obf_flag, enc_flag)
  let compress = _compress_preserved(existing, compress_flag, mode)
  let total_size = fs.size(filepath)
  let prefix_len = total_size
  if replace_offset != nil {
    prefix_len = replace_offset
  }
  let sign_ctx = nil
  if opt_sign {
    sign_ctx = _make_sign_context(filepath, prefix_len)
    if sign_ctx == nil {
      _fail(_build_error)
      return 1
    }
  }
  let encoded = _encode_payload(_payload_object(payload), mode, compress, sign_ctx)
  if encoded == nil {
    _fail(_build_error)
    return 1
  }
  let trailer = encoded["trailer"]
  let dest = _dest_for(filepath)
  if opt_dry_run {
    let verb = replace_offset != nil and "update" or "add"
    print("[dry-run] would " + verb + " a " + str(len(trailer)) + "-byte trailer in '" + dest + "' (mode: " + _trailer_label(mode, encoded["compressed"]) + ")")
    if opt_json {
      print(json.stringify({"file": dest, "status": "dry-run", "action": "inject", "mode": mode, "compressed": encoded["compressed"], "trailer_bytes": len(trailer), "offset": prefix_len}))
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
    print(json.stringify({"file": dest, "status": "ok", "action": replace_offset != nil and "update" or "inject", "mode": mode, "compressed": encoded["compressed"], "trailer_bytes": len(trailer), "offset": prefix_len}))
  } else {
    let verb2 = "inserted into"
    if replace_offset != nil {
      verb2 = "updated in"
    }
    _say(_paint("32", "✓") + " Metadata and message " + verb2 + " '" + dest + "' [" + _trailer_label(mode, encoded["compressed"]) + ", +" + str(len(trailer)) + " bytes].")
  }
  return 0
}

# ---- edit (remove / clear without a full inject) --------------------------------

fn cmd_edit_one(filepath, remove_keys, clear_msg, clear_meta, clear_attach, raw_flag, obf_flag, compress_flag, enc_flag) {
  if opt_stego {
    return _cmd_edit_stego(filepath, remove_keys, clear_msg, clear_meta, clear_attach)
  }
  if opt_sidecar {
    if enc_flag or opt_sign {
      _fail("--encrypt and --sign are not supported with --sidecar; use a trailer instead")
      return 1
    }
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
    if info["signature"] == "valid_embedded" or info["signature"] == "valid_trusted" {
      if not opt_sign {
        _warn("the existing Ed25519 signature does not cover the updated payload and will be removed (pass --sign --private-key to re-sign).")
      }
    }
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
  let mode = _mode_preserved(info, raw_flag, obf_flag, enc_flag)
  let compress = _compress_preserved(info, compress_flag, mode)
  let sign_ctx2 = nil
  if opt_sign {
    sign_ctx2 = _make_sign_context(filepath, replace_offset)
    if sign_ctx2 == nil {
      _fail(_build_error)
      return 1
    }
  }
  let encoded = _encode_payload(_payload_object(payload), mode, compress, sign_ctx2)
  if encoded == nil {
    _fail(_build_error)
    return 1
  }
  let dest = _dest_for(filepath)
  if opt_dry_run {
    print("[dry-run] would rewrite the trailer in '" + dest + "' (" + str(len(encoded["trailer"])) + " bytes, mode: " + _trailer_label(mode, encoded["compressed"]) + ")")
    if opt_json {
      print(json.stringify({"file": dest, "status": "dry-run", "action": "edit", "mode": mode, "compressed": encoded["compressed"], "trailer_bytes": len(encoded["trailer"]), "offset": replace_offset}))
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
    print(json.stringify({"file": dest, "status": "ok", "action": "edit", "mode": mode, "compressed": encoded["compressed"], "trailer_bytes": len(encoded["trailer"]), "offset": replace_offset}))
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
      let status_text = "CORRUPT"
      if info["error"] == "encrypted" {
        status_text = "ENCRYPTED"
      } else if info["error"] == "auth_failed" {
        status_text = "AUTHENTICATION FAILED"
      } else if info["error"] == "signature_invalid" {
        status_text = "SIGNATURE INVALID"
      }
      print(_paint("2", "Status") + "        : " + _paint("31;1", status_text))
      print(_paint("2", "Detail") + "        : " + detail)
      if info["stego"] == true {
        print(_paint("2", "Byte offset") + "   : " + str(info["offset"]) + " (embedded size: " + str(info["total_trailer_bytes"]) + " bytes)")
      } else {
        print(_paint("2", "Byte offset") + "   : " + str(info["offset"]) + " (trailer size: " + str(info["total_trailer_bytes"]) + " bytes)")
      }
      print("")
      if info["stego"] == true {
        print("A steganographic payload was found but cannot be read safely.")
        print("Run: bytemark '" + filepath + "' --stego --strip-meta --passphrase-file <file>")
      } else if opt_sidecar {
        print("A trailer was found but cannot be read safely.")
        print("Fix or remove the sidecar file: '" + _resolve_sidecar_path(filepath) + "'")
      } else {
        print("A trailer was found but cannot be read safely.")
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
  } else if info["stego"] == true {
    mode_name = "stego-lsb"
    mode_text = "Steganographic LSB (" + (info["carrier"] == nil and "carrier" or info["carrier"]) + ", encrypted, file size unchanged)"
  } else if info["encrypted"] == true {
    mode_name = "encrypted"
    mode_text = "Encrypted (AES-256-GCM, passphrase)"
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
  } else if info["encrypted"] == true and info["integrity"] == "ok" {
    integrity_text = "OK (AES-GCM authentication verified)"
    if info["compressed"] == true {
      integrity_text = "OK (AES-GCM authentication verified, zlib-compressed)"
    }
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
      "encrypted": info["encrypted"] == true,
      "integrity": info["integrity"],
      "signature": info["signature"] == nil and "absent" or info["signature"],
      "signature_key": info["signature_key"],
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
      if info["stego"] == true {
        out["stego"] = true
        out["carrier"] = info["carrier"]
        out["capacity_bytes"] = info["capacity_bytes"]
        out["payload_bytes"] = info["payload_bytes"]
      }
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
    if info["stego"] == true {
      print(_paint("2", "Embedded") + "     : " + str(info["payload_bytes"]) + " bytes in carrier LSBs (carrier offset " + str(info["offset"]) + ", capacity " + str(info["capacity_bytes"]) + " bytes)")
    } else {
      print(_paint("2", "Trailer") + "      : " + str(info["total_trailer_bytes"]) + " bytes at offset " + str(info["offset"]) + " (0x" + _hex_n(info["offset"], 1) + ")")
    }
  } else {
    print(_paint("2", "Sidecar") + "      : " + _resolve_sidecar_path(filepath))
  }
  print(_paint("2", "Mode") + "         : " + mode_text)
  print(_paint("2", "Integrity") + "    : " + _paint("32", "✓") + " " + integrity_text)
  if info["signature"] == "valid_embedded" or info["signature"] == "valid_trusted" {
    let fp = substr(crypto.sha256(crypto.hex_decode(info["signature_key"])), 0, 16)
    let trusted_note = info["signature"] == "valid_trusted" and " (trusted key)" or " (embedded key)"
    print(_paint("2", "Signature") + "    : " + _paint("32", "✓") + " Ed25519 valid" + trusted_note + ", key " + fp)
  }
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
      let what_err = info["stego"] == true and "steganographic payload is " or "trailer is "
      print(_paint("31;1", "✗") + " '" + filepath + "': " + what_err + info["error"] + " (" + detail + ").")
    }
    return 1
  }
  let mode_name2 = "obfuscated"
  if opt_sidecar {
    mode_name2 = "sidecar"
  } else if info["stego"] == true {
    mode_name2 = "stego-lsb"
  } else if info["encrypted"] == true {
    mode_name2 = "encrypted"
  } else if not info["obfuscated"] {
    mode_name2 = "raw"
  }
  if opt_json {
    let outv = {
      "file": filepath,
      "status": "ok",
      "ok": true,
      "mode": mode_name2,
      "compressed": info["compressed"] == true,
      "encrypted": info["encrypted"] == true,
      "integrity": info["integrity"],
      "signature": info["signature"] == nil and "absent" or info["signature"],
      "signature_key": info["signature_key"],
      "offset": info["offset"],
      "trailer_bytes": info["total_trailer_bytes"]
    }
    if info["stego"] == true {
      outv["stego"] = true
      outv["carrier"] = info["carrier"]
      outv["capacity_bytes"] = info["capacity_bytes"]
      outv["payload_bytes"] = info["payload_bytes"]
    }
    print(json.stringify(outv))
  } else {
    let what = "trailer OK"
    if opt_sidecar {
      what = "sidecar metadata OK"
    } else if info["stego"] == true {
      what = "steganographic payload OK"
    }
    let sig_note = ""
    if info["signature"] == "valid_embedded" or info["signature"] == "valid_trusted" {
      sig_note = ", signature: valid"
    }
    print(_paint("32", "✓") + " '" + filepath + "': " + what + " (" + mode_name2 + ", integrity: " + info["integrity"] + sig_note + ").")
  }
  return 0
}

# ---- strip ------------------------------------------------------------------------

fn cmd_strip_one(filepath) {
  if opt_stego {
    let passphrase = _resolve_passphrase()
    if passphrase == nil {
      _fail(_pass_error != "" and _pass_error or "no passphrase supplied (use --passphrase, --passphrase-file, or BYTEMARK_PASSPHRASE); --stego requires one")
      return 1
    }
    let host = nil
    try {
      host = fs.read(filepath)
    } catch e {
      _fail("could not read '" + filepath + "': " + str(e))
      return 1
    }
    let carrier = _stego_carrier(host)
    if carrier == nil {
      _fail(_stego_error + " in '" + filepath + "'")
      return 1
    }
    let stripped = _stego_strip_host(host, carrier, passphrase)
    if stripped == nil {
      if _stego_error != "" {
        _fail(_stego_error + " in '" + filepath + "'")
        return 1
      }
      if opt_json {
        print(json.stringify({"file": filepath, "status": "not_found", "action": "strip", "mode": "stego-lsb"}))
      } else {
        print("No steganographic payload found in '" + filepath + "' (none embedded, or wrong passphrase).")
      }
      return 0
    }
    let dest = _dest_for(filepath)
    if opt_dry_run {
      print("[dry-run] would randomize " + str(stripped["embedded_bytes"]) + " embedded bytes in '" + dest + "' (steganographic LSB, " + carrier["format"] + " carrier, file size unchanged)")
      if opt_json {
        print(json.stringify({"file": dest, "status": "dry-run", "action": "strip", "mode": "stego-lsb", "carrier": carrier["format"], "removed_bytes": stripped["embedded_bytes"], "offset": carrier["offset"]}))
      }
      return 0
    }
    try {
      _write_whole_file(filepath, dest, stripped["host"])
    } catch e {
      _fail("could not write '" + dest + "': " + str(e))
      return 1
    }
    if opt_json {
      print(json.stringify({"file": dest, "status": "ok", "action": "strip", "mode": "stego-lsb", "carrier": carrier["format"], "removed_bytes": stripped["embedded_bytes"], "offset": carrier["offset"]}))
    } else {
      _say(_paint("32", "✓") + " Removed steganographic payload from '" + dest + "'. File size unchanged (carrier LSBs randomized; the original bits cannot be restored).")
    }
    return 0
  }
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
  _skip_decrypt = true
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
    _skip_decrypt = false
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
    if info["encrypted"] == true {
      mode_name = "encrypted"
    } else if not info["obfuscated"] {
      mode_name = "raw"
    }
    push(rows, {
      "file": path,
      "status": info["error"] == nil and "ok" or info["error"],
      "mode": mode_name,
      "encrypted": info["encrypted"] == true,
      "signature": info["signature"] == nil and "absent" or info["signature"],
      "compressed": info["compressed"] == true,
      "offset": info["offset"],
      "trailer_bytes": info["total_trailer_bytes"],
      "updated_at": updated
    })
  }
  if opt_json {
    print(json.stringify({"target": target, "status": "ok", "recursive": opt_recursive, "count": len(rows), "files": rows}))
    _skip_decrypt = false
    return 0
  }
  if len(rows) == 0 {
    print("No files with ByteMark trailers found under '" + target + "'.")
    _skip_decrypt = false
    return 0
  }
  for row in rows {
    let line = "  " + row["file"] + "  [" + row["mode"] + "]  trailer " + str(row["trailer_bytes"]) + " bytes at offset " + str(row["offset"])
    if row["status"] == "encrypted" {
      line += "  " + _paint("33", "ENCRYPTED")
    } else if row["status"] != "ok" {
      line += "  " + _paint("31;1", "CORRUPT (" + row["status"] + ")")
    }
    print(line)
  }
  print("Found " + str(len(rows)) + " file(s) with ByteMark trailers under '" + target + "'.")
  _skip_decrypt = false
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

# ---- keygen -----------------------------------------------------------------------

fn cmd_keygen(priv_path) {
  if fs.exists(priv_path) and not force_mode {
    _fail("private key file '" + priv_path + "' already exists (pass --force to overwrite)")
    return 1
  }
  let kp = nil
  try {
    kp = crypto.ed25519_keygen()
  } catch e {
    _fail("key generation needs C+ >= 1.7.2 built with OpenSSL (" + str(e) + ")")
    return 1
  }
  if kp == nil or kp["private"] == nil {
    _fail("key generation failed")
    return 1
  }
  let pub_path = priv_path + ".pub"
  if fs.exists(pub_path) and not force_mode {
    _fail("public key file '" + pub_path + "' already exists (pass --force to overwrite)")
    return 1
  }
  try {
    fs.write_atomic(priv_path, kp["private"] + "\n")
    fs.chmod(priv_path, 384)
    fs.write_atomic(pub_path, kp["public"] + "\n")
  } catch e {
    _fail("could not write key files: " + str(e))
    return 1
  }
  let fp = substr(crypto.sha256(crypto.hex_decode(kp["public"])), 0, 16)
  if opt_json {
    print(json.stringify({"status": "ok", "action": "keygen", "private_key": priv_path, "public_key": pub_path, "public": kp["public"], "fingerprint": fp}))
  } else {
    _say(_paint("32", "✓") + " Ed25519 key pair written.")
    _say("  Private key : " + priv_path + " (mode 0600, keep secret)")
    _say("  Public key  : " + pub_path)
    _say("  Public      : " + kp["public"])
    _say("  Fingerprint : " + fp)
  }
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
  print("  bytemark --keygen <private-file>         generate an Ed25519 signing key pair")
  print("")
  print("Inject options:")
  print("  --msg <text>            message text")
  print("  --msg-file <path|->     read the message from a file, or from stdin with -")
  print("  --meta <key=value>      metadata pair, repeatable")
  print("  --attach <path>         attach a binary file, repeatable")
  print("  --raw                   store the payload as plain JSON (with checksum)")
  print("  --obfuscate             force obfuscated storage when updating")
  print("  --compress              zlib-compress the payload (obfuscated/encrypted only)")
  print("  --encrypt               store the payload AES-256-GCM encrypted (passphrase, C+ >= 1.7.2)")
  print("  --stego                 embed in BMP/WAV carrier LSBs instead of a trailer (size unchanged, passphrase required)")
  print("  --passphrase <text>     passphrase for --encrypt (visible in process list; prefer file/env)")
  print("  --passphrase-file <p>   read the passphrase from a file (first line)")
  print("  --sign                  attach an Ed25519 signature over file bytes + payload")
  print("  --private-key <file>    private key file for --sign (see --keygen)")
  print("  --trusted-key <file>    public key file to verify signatures against")
  print("  --keygen <private-file> generate an Ed25519 key pair (also writes <file>.pub)")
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
  print("  * --stego works only on uncompressed 24/32-bit BMP and PCM WAV files.")
  print("    The file size never changes and a passphrase is mandatory, but any")
  print("    re-encode destroys the payload and stripping cannot restore the")
  print("    original carrier LSBs. It hides data from casual inspection only.")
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
let keygen_path = nil
let raw_flag = false
let obf_flag = false
let compress_flag = false
let clear_msg = false
let clear_meta = false
let clear_attach = false
let edit_requested = false

let bare_flags = ["--inject", "--read-meta", "--strip-meta", "--verify", "--scan", "--list", "--raw", "--obfuscate", "--compress", "--encrypt", "--stego", "--sign", "--force", "--quiet", "--json", "--dry-run", "--backup", "--case-sensitive", "--regex", "--recursive", "--clear-msg", "--clear-meta", "--clear-attachments", "--no-color", "--no-preserve-times", "--help", "--version"]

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
  } else if not no_flags and name == "--encrypt" {
    opt_encrypt = true
    i += 1
  } else if not no_flags and name == "--stego" {
    opt_stego = true
    i += 1
  } else if not no_flags and name == "--sign" {
    opt_sign = true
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
  } else if not no_flags and (name == "--msg" or name == "--msg-file" or name == "--meta" or name == "--attach" or name == "--remove" or name == "--get" or name == "--search" or name == "--extract" or name == "--output" or name == "--tool" or name == "--color" or name == "--head" or name == "--tail" or name == "--passphrase" or name == "--passphrase-file" or name == "--private-key" or name == "--trusted-key" or name == "--keygen") {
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
    } else if name == "--passphrase" {
      if value == "" {
        _fail("option '--passphrase' must not be empty")
        exit(1)
      }
      opt_passphrase = value
    } else if name == "--passphrase-file" {
      if value == "" {
        _fail("option '--passphrase-file' requires a non-empty path")
        exit(1)
      }
      opt_passphrase_file = value
    } else if name == "--private-key" {
      if value == "" {
        _fail("option '--private-key' requires a non-empty path")
        exit(1)
      }
      opt_private_key = value
    } else if name == "--trusted-key" {
      if value == "" {
        _fail("option '--trusted-key' requires a non-empty path")
        exit(1)
      }
      opt_trusted_key = value
    } else if name == "--keygen" {
      if value == "" {
        _fail("option '--keygen' requires a non-empty path")
        exit(1)
      }
      action = "keygen"
      keygen_path = value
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

if len(files) == 0 and action != "keygen" {
  _fail("target file is missing")
  usage()
  exit(1)
}
if action == "keygen" and len(files) > 0 {
  _fail("--keygen takes no target file")
  exit(1)
}
if opt_sidecar and opt_output != nil {
  _fail("--sidecar cannot be combined with --output")
  exit(1)
}
if opt_encrypt and (raw_flag or obf_flag) {
  _fail("--encrypt cannot be combined with --raw or --obfuscate")
  exit(1)
}
if opt_sidecar and opt_encrypt {
  _fail("--encrypt cannot be combined with --sidecar")
  exit(1)
}
if opt_sidecar and opt_sign {
  _fail("--sign cannot be combined with --sidecar")
  exit(1)
}
if opt_private_key != nil and not opt_sign {
  _fail("--private-key requires --sign")
  exit(1)
}
if opt_stego and opt_sidecar {
  _fail("--stego cannot be combined with --sidecar")
  exit(1)
}
if opt_stego and opt_sign {
  _fail("--sign is not supported with --stego (a signature cannot cover bytes that embedding rewrites)")
  exit(1)
}
if opt_stego and opt_encrypt {
  _fail("--encrypt is redundant with --stego: steganographic payloads are always passphrase-encrypted")
  exit(1)
}
if opt_stego and (raw_flag or obf_flag) {
  _fail("--stego cannot be combined with --raw or --obfuscate")
  exit(1)
}
if opt_stego and opt_trusted_key != nil {
  _fail("--trusted-key is not supported with --stego")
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
if opt_sign and action != "inject" and action != "edit" {
  _fail("--sign requires --inject or an edit (--remove/--clear-*)")
  exit(1)
}
if opt_encrypt and action != "inject" and action != "edit" {
  _fail("--encrypt requires --inject or an edit (--remove/--clear-*)")
  exit(1)
}
if opt_stego and action != "inject" and action != "edit" and action != "read" and action != "get" and action != "search" and action != "extract" and action != "verify" and action != "strip" {
  _fail("--stego requires --inject, an edit (--remove/--clear-*), --read-meta, --get, --search, --extract, --verify, or --strip-meta")
  exit(1)
}
if opt_stego and compress_flag {
  _warn("--compress is implied by --stego (payloads are always zlib-compressed when that shrinks them) and is ignored here.")
}
if opt_trusted_key != nil {
  trusted_key_hex = _read_key_file(opt_trusted_key, "trusted key")
  if trusted_key_hex == nil {
    _fail(_crypto_error)
    exit(1)
  }
}
if opt_sidecar and (raw_flag or compress_flag) {
  _warn("--raw/--compress have no effect with --sidecar and are ignored.")
}

if action != "scan" and action != "keygen" {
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
if action == "keygen" {
  final_status = cmd_keygen(keygen_path)
} else if action == "scan" {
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
      rc = cmd_inject_one(f, msg_input, meta_list, attach_list, remove_list, clear_msg, clear_meta, clear_attach, raw_flag, obf_flag, compress_flag, opt_encrypt)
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
      rc = cmd_edit_one(f, remove_list, clear_msg, clear_meta, clear_attach, raw_flag, obf_flag, compress_flag, opt_encrypt)
    } else if action == "extract" {
      rc = cmd_extract_one(f, extract_target)
    }
    if rc != 0 and final_status == 0 {
      final_status = rc
    }
  }
}
exit(final_status)
