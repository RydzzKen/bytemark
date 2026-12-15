# ByteMark

ByteMark menyisipkan metadata dan pesan ke dalam file apa pun tanpa mengubah
byte aslinya, lalu membacanya kembali dari trailer di akhir file. Default-nya
payload di-obfuscate dengan stream XOR berbasis SHA-256 dan dilindungi checksum;
mode `--raw` menyimpan JSON polos.

ByteMark adalah script C+ (`bytemark.cp`), bukan binary mandiri. Runtime C+
versi **1.7.0 atau lebih baru** dibutuhkan agar bisa dipasang sebagai command
lewat registry.

## Instalasi

```sh
cplus install bytemark
```

Perintah di atas memasang modul ke
`~/.local/share/cplus/modules/bytemark.cp` dan membuat launcher
`~/.local/bin/bytemark`. Pastikan `~/.local/bin` ada di `PATH`.

Setelah itu ByteMark bisa dipanggil dari direktori mana pun:

```sh
bytemark foto.png --read-meta
```

Update dan hapus:

```sh
cplus update bytemark
cplus uninstall --yes bytemark
```

Uninstall hanya menghapus launcher yang masih ditandai
`# cplus-app-launcher: bytemark`; file lain dengan nama sama tidak disentuh.

## Pemakaian

```text
ByteMark :: V1.1.0

1. Hex/Text Viewer:
   bytemark <file> [--tool <xxd|hexdump|cat>] [--head N | --tail N]

2. Sisipkan Metadata / Pesan (Default: Obfuscated):
   bytemark <file> --inject [--msg "teks"] [--msg-file file.txt] [--meta "k=v"] [--raw] [--force]

3. Baca, Cari, atau Hapus Metadata / Pesan:
   bytemark <file> --read-meta
   bytemark <file> --search <kata_kunci>
   bytemark <file> --strip-meta
```

Contoh:

```sh
bytemark example.png --inject --msg "catatan rilis" --meta "versi=1.0"
bytemark example.png --read-meta
bytemark example.png --search rilis
bytemark example.png --strip-meta
```

`--msg-file` membaca pesan dari file teks. `--meta` boleh diulang untuk beberapa
pasangan `key=value`.

### Update metadata

Inject ulang pada file yang sudah punya trailer akan mempertahankan metadata dan
pesan lama, lalu menimpa bagian yang diberikan lewat argumen baru. Penggantian
trailer dilakukan secara atomik untuk file sampai 64 MiB.

### Format berisiko

Trailer tambahan dapat merusak container yang menyimpan indeks di akhir file.
ByteMark mendeteksi ZIP (termasuk DOCX/XLSX/EPUB/JAR), gzip, bzip2, xz, 7z, dan
RAR. Injeksi ke format tersebut ditolak kecuali memakai `--force`:

```sh
bytemark arsip.zip --inject --msg "test" --force
```

Gunakan `--strip-meta` untuk mengembalikan file ke kondisi semula. Untuk file
yang lebih besar dari 64 MiB, metadata ditulis tanpa atomic replace dan
ByteMark menampilkan peringatan.

## Format trailer

Trailer terdiri dari payload, magic 16 byte, dan 8 digit panjang payload:

```text
<payload><bytemark_OBF_V2:><8 digit panjang>
<payload><bytemark_RAW_V2:><8 digit panjang>
```

Payload obfuscated berisi salt 8 byte, checksum 16 byte, lalu ciphertext.
Trailer V2 lama tetap dapat dibaca.

## Development

Jalankan langsung dari source:

```sh
cplus bytemark.cp example.png --read-meta
```

Tes regresi (butuh `cplus` di `PATH` dan `python3`):

```sh
bash tests/run.sh
```

Tes mencakup roundtrip obfuscated/raw, trailer JSON cacat, checksum rusak,
kompatibilitas V2 lama, guard ZIP/gzip, konten NUL, dan update atomik.

## Lisensi

MIT.
