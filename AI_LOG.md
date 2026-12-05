# AI Usage Log - Proyek PhishGuard

Dokumen ini mencatat pemanfaatan kecerdasan buatan (AI) sebagai asisten belajar selama proses pembuatan aplikasi **PhishGuard** (Detektor URL Phishing Berbasis Heuristik).

---

## 1. Informasi Umum
* **AI Tool yang Digunakan:** Gemini (Google)
* **Tujuan Penggunaan:**
  1. Memahami konsep dasar routing `GET` dan `POST` pada framework Flask.
  2. Merancang logika pengecekan heuristik URL (panjang link, *punycode*, *URL shortener*, dan kata kunci berbahaya).
  3. Membantu mencari penyebab *error* (*debugging*) saat memvalidasi input kosong pada form HTML.
  4. Menyusun struktur *flowchart* alur program dan draf dokumentasi proyek.

---

## 2. Contoh Prompt & Interaksi

### Interaksi 1: Memahami Konsep Flask (`GET` vs `POST`)
* **Prompt yang ditulis:**
  > *"Intinya get itu untuk mendapatkan dan post itu untuk nge receive atau gimana saya masih bingung"*
* **Respons / Bantuan AI:**
  AI menjelaskan perbedaan arah pengiriman data: `GET` digunakan browser untuk meminta halaman awal dari server, sedangkan `POST` digunakan browser untuk mengirim data input URL dari form ke backend Python.
* **Verifikasi & Modifikasi yang Dilakukan:**
  Saya langsung mempraktikkannya di file `main.py` pada fungsi `index()` dengan menambahkan parameter `methods=["GET", "POST"]`, lalu mengujinya di browser untuk memastikan form bisa mengirim teks ke fungsi `cek_phishing()`.

### Interaksi 2: Menyusun Struktur Logika & Flowchart
* **Prompt yang ditulis:**
  > *"Struktur & Isi Flowchart PhishGuard: Mulai, Input Awal, Percabangan Validasi Input, Analisis Heuristik, Perulangan Keyword & TLD, Skor Akhir, Output, Selesai. Buatkan flowchart dengan desain simple."*
* **Respons / Bantuan AI:**
  AI memberikan referensi alur logika dan percabangan keputusan (`if/else`) serta perulangan (`for` loop) untuk memindai daftar TLD/keyword.
* **Verifikasi & Modifikasi yang Dilakukan:**
  Saya tidak memakai gambar mentah dari AI, melainkan menggambar ulang *flowchart* sendiri secara manual menggunakan **diagrams.net (draw.io)** agar alurnya benar-benar sesuai dengan kode di `detector.py` dan mengekspornya ke folder `docs/`.

---

## 3. Bagian yang Dikerjakan Sendiri vs Dibantu AI
* **Dikerjakan & Dimodifikasi Sendiri:**
  * Penulisan ulang seluruh kode di `main.py`, `detector.py`, dan tampilan antarmuka `index.html`.
  * Penentuan daftar kata kunci (*keywords*) phishing, ekstensi domain berisiko (TLD), dan bobot skor risiko.
  * Pembuatan diagram alur (*flowchart*) di draw.io serta pengujian seluruh skenario input.
* **Dibantu AI:**
  * Penjelasan konsep cara kerja Flask dan metode string Python seperti `.strip()`.
  * Penyusunan kerangka dokumentasi (`README.md` dan `AI_LOG.md`) serta poin-poin penjelasan presentasi.

---

## 4. Pelajaran yang Didapat
Melalui diskusi dengan AI, saya belajar bahwa AI sangat membantu untuk menjelaskan konsep yang membingungkan (seperti alur *request* HTTP dan validasi input), namun seluruh kode tetap harus dipahami, diuji coba sendiri, dan disesuaikan agar berjalan tanpa *error*.