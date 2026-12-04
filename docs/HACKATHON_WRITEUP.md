# ZEUSKILLER · Hackathon 2026

## Masalah dan tujuan

Analis dapat menjumpai frasa yang sama pada promosi judi, berita penegakan hukum dan kampanye pencegahan. Menandai semua kemunculan frasa menghasilkan pekerjaan tinjauan yang mahal. ZEUSKILLER membantu analis menyaring kandidat, membaca alasan penandaan dan memeriksa bukti sebelum mengirim laporan melalui jalur resmi.

## Metode

Kandidat berasal dari daftar analis, inventaris berizin, dataset lokal, sitemap yang diizinkan atau API pencarian resmi. Sumber dan waktu penemuan tercatat. HTTPX dan asyncio mengambil HTML dalam batas anggaran, lingkup, robots dan interval per domain. SQLite WAL menyimpan antrean serta checkpoint. Diagram dan kontrak setiap tahap tersedia dalam [dokumen arsitektur](ARCHITECTURE.md).

Ekstraktor mengambil judul, metadata bahasa, teks, heading, tujuan tautan dan teks alternatif. Aturan berbobot membedakan topik, promosi, transaksi, ajakan dan konteks pencegahan. Perubahan terhadap baseline yang disetujui dapat menambahkan indikasi anomali. Penilaian relevansi Indonesia menggunakan bahasa, mata uang, geografis dan konteks domain. Penilaian hukum berada pada pihak berwenang.

Aturan memproses halaman terlebih dahulu. Pada halaman ambigu, AI opsional menerima cuplikan yang dibatasi dan disunting. Respons JSON diperiksa terhadap skema dan kutipan yang benar-benar ada. Anggaran lokal membatasi panggilan, dan cache menyertakan identitas provider, model, konten serta versi prompt. Uji integrasi memakai mock. Pengujian kredensial provider dan mutu model pada data lapangan masih terbuka.

Pembandingan URL, tujuan redirect dan SHA-256 mendeteksi pengulangan. Petunjuk kemiripan teks opsional memakai RapidFuzz. Analis dapat membaca bukti, memberi catatan, meminta pemeriksaan ulang dan merekam keputusan. Hanya keputusan manusia yang memenuhi syarat untuk laporan terverifikasi. Ekspor untuk formulir kompetisi menyimpan path yang peka huruf besar-kecil serta menggabungkan variasi sesuai aturan penyelenggara. [Aturan IMPHNEN](https://imphnen.dev/hackaton-anti-judol/info)

## Hasil pengembangan

Pada 12 contoh evaluasi sintetis terpisah, filter konteks mengurangi positif palsu dari tiga menjadi satu. Satu promosi tersirat terlewat di kedua mode. Sampel kecil ini memberi contoh kegagalan yang perlu diperiksa oleh analis. Pengukuran throughput, latensi, CPU dan RSS tersedia bersama ukuran dataset dan prosedur reproduksi. [Benchmark dan matriks konfusi](BENCHMARKS.md)

![Tampilan terminal dari pemindaian fixture sintetis](images/fixture-dashboard.svg)

## Reproduksi

```sh
uv sync --locked
uv run zeuskiller init
uv run zeuskiller doctor
uv run zeuskiller test-fixtures
uv run zeuskiller scan --fixtures --rules-only
uv run pytest -q
uv run python scripts/benchmark.py
```

Perintah demonstrasi memakai halaman fiktif, dan benchmark memakai server HTTP lokal. Pemeriksaan SSRF, DNS rebinding, anggaran, persetujuan tinjauan dan ekspor dapat dijalankan tanpa sumber eksternal. [Panduan operator](USER_GUIDE.md) · [Keamanan](SECURITY.md)

## Batasan dan pekerjaan berikutnya

Klasifikasi deterministik mencakup promosi judi, transaksi, dugaan anomali dengan baseline, dan pola phishing terbatas. Kategori penipuan yang lebih luas memerlukan contoh berlabel dan aturan tambahan. Komponen Playwright tersedia untuk worker Linux terisolasi dan memerlukan uji pada host tersebut. macOS telah diuji dengan ekstraksi statis. Evaluasi berikutnya membutuhkan label analis pada data yang sah diperoleh. Write-up ini mendokumentasikan pengembangan dengan data sintetis. Temuan kompetisi dan keputusan juri belum tersedia.
