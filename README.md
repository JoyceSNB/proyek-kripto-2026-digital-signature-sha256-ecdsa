# SigDoc

Aplikasi web untuk menandatangani dan memverifikasi dokumen secara digital memakai **SHA-256** dan **ECDSA (P-256)**. Semua proses kriptografi berjalan di browser lewat Web Crypto API, jadi kunci privat tidak pernah dikirim ke mana pun.

## Fitur
- Membuat pasangan kunci (JWK / PEM) dan menyimpan kunci publik di direktori.
- Menandatangani dokumen (PDF, DOCX, gambar, TXT) dan menghasilkan berkas tanda tangan terpisah `.sig.json`.
- Memverifikasi dokumen dengan hasil VALID / TIDAK VALID dan perbandingan hash.
- Panel inspeksi untuk melihat nilai hash, tanda tangan, dan kunci publik.

## Menjalankan
Tidak ada dependensi yang perlu diinstal. Jalankan server lokal dari folder proyek:

```bash
python -m http.server 8000
# atau: npx serve .
```

Lalu buka http://localhost:8000.

## Pengujian
Butuh Node.js 18 atau lebih baru:

```bash
node test/test.js
```

Folder `contoh/` berisi dokumen contoh untuk mencoba verifikasi.

## Struktur
```
index.html       antarmuka
style.css        tampilan
favicon.svg      ikon aplikasi
app.js           logika antarmuka
crypto-core.js   fungsi kriptografi (SHA-256 + ECDSA)
test/            pengujian otomatis
contoh/          dokumen contoh
```
