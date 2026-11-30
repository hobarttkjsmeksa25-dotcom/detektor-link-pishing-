# PhishGuard

Aplikasi web sederhana berbasis **Flask** untuk mendeteksi indikasi link *phishing* menggunakan pendekatan aturan heuristik pada struktur URL, domain, TLD, dan kata kunci pancingan.

## Struktur Proyek

```text
phisguard-app/
├── docs/
│   ├── .gitkeep
│   └── riset.md
├── templates/
│   └── index.html
├── .gitignore
├── detector.py
├── main.py
├── README.md
└── requirements.txt
```

## Cara Menjalankan

1. Pasang dependensi:
   ```bash
   pip install -r requirements.txt
   ```
2. Jalankan aplikasi:
   ```bash
   python main.py
   ```
3. Buka di browser:
   ```text
   [http://127.0.0.1:5000](http://127.0.0.1:5000)
   ```

## Aturan Heuristik & Skoring

* **Bukan HTTPS** (`scheme != "https"`): `+20`
* **Alamat IP sebagai host**: `+35`
* **Karakter `@` pada URL**: `+30`
* **Subdomain berlapis** (`>= 3` titik pada host non-IP): `+15`
* **Banyak tanda hubung (`-`) pada domain** (`>= 2`): `+20`
* **Panjang URL > 75 karakter**: `+15`
* **TLD berisiko** (`.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.xyz`, `.top`, `.click`, `.zip`): `+25`
* **Kata kunci pancingan pada path/query**: `+15`

## Klasifikasi Tingkat Risiko

* **Relatif Aman**: skor `< 25`
* **Waspada / Mencurigakan**: skor `25 – 49`
* **Berisiko Tinggi**: skor `>= 50`