# Panduan pengguna

## Instalasi dan diagnosis

Pada macOS atau Linux, jalankan `sh scripts/setup.sh` dari repositori. Skrip memasang dependensi terkunci, menyiapkan basis data dan menjalankan uji luring. Gunakan akun biasa. Folder kerja menentukan letak penyimpanan bawaan. Jalankan perintah dari folder yang sama atau tentukan lokasi absolut melalui `ZEUS_DATABASE` dan `ZEUS_CONFIG`.

```sh
uv run zeuskiller --help
uv run zeuskiller config show --profile low-resource
uv run zeuskiller doctor
uv run zeuskiller test-fixtures
```

Profil bawaan memakai 10 worker. Profil `low-resource` memakai 3 worker, batas 512 KiB per respons dan satu worker AI. Keduanya membatasi satu permintaan bersamaan per domain terdaftar dan memberi jeda minimal satu detik. Profil, anggaran dan daftar host terlihat melalui CLI atau basis data.

## Impor dan penemuan

TXT berisi satu URL HTTP(S) lengkap per baris. CSV memerlukan kolom `url`. JSON menerima array berisi string atau objek. JSONL menerima satu rekaman JSON per baris. Objek boleh memuat `context` dan `category`. File dibatasi 32 MiB. Dataset publik yang diunduh dengan izin dan inventaris dapat diimpor dengan atribusi sumber.

```sh
uv run zeuskiller import candidates.csv --source inventaris-tim
uv run zeuskiller discover --provider dataset --input dataset.jsonl
uv run zeuskiller discover --provider mock
uv run zeuskiller scan --fixtures --profile low-resource
```

Untuk sitemap yang boleh diakses, pilih `discover --provider sitemap --url URL_SITEMAP --scope HOST --budget 5`. Satu sitemap bertipe urlset diproses per pemanggilan. Untuk pencarian resmi, simpan `ZEUS_SEARCH_API_KEY` di lingkungan, lalu gunakan `discover --provider brave --query KATA_KUNCI --scope HOST --budget 1`. Setiap pemanggilan memakai paling banyak satu pencarian, mengambil hingga 20 hasil dan menyaring host. Pastikan ketentuan akun penyedia mengizinkan penggunaan dan penyimpanan hasil. [Dokumentasi Brave](https://api-dashboard.search.brave.com/app/documentation/web-search/get-started)

## Pemindaian dan pemulihan

Contoh ini hanya membuat antrean lokal dengan domain sintetis.

```sh
uv run zeuskiller scan --dry-run --rules-only --url https://inventaris.example/berita \
  --scope inventaris.example --budget 10 --profile low-resource
uv run zeuskiller status
```

Untuk halaman yang memang diizinkan, gunakan sumber `--url`, `--input`, atau kandidat yang telah diimpor. Ulangi `--scope` untuk setiap hostname, termasuk tujuan redirect yang diizinkan. Mode daring dimulai ketika `--dry-run` dihilangkan atau sesi dilanjutkan. Sertakan `--competition` untuk pengumpulan kompetisi. Pastikan izin sumber dan periode kegiatan sebelum penemuan daring.

Tekan Ctrl+C untuk menjeda. Gunakan ID dari terminal atau `status`.

```sh
uv run zeuskiller resume SESSION_ID --plain
uv run zeuskiller resume SESSION_ID --extra-budget 8
uv run zeuskiller resume SESSION_ID --extra-seconds 300
uv run zeuskiller scan --session SESSION_ID
```

Anggaran mencakup robots, retry dan redirect. Slot yang sudah dipesan tetap terpakai jika proses terputus saat melakukan permintaan. Pekerjaan selesai tetap tersimpan. Permintaan yang terputus sebelum penyimpanan hasil dapat diulang. Sesi berstatus `IMPORT_FAILED` memerlukan impor ulang setelah memperbaiki berkas. Impor ulang menggabungkan URL yang sama.

## Bukti dan keputusan

```sh
uv run zeuskiller findings list
uv run zeuskiller findings show FINDING_ID
uv run zeuskiller findings review FINDING_ID
uv run zeuskiller stats
```

Tinjau teks asli yang telah disanitasi, konteks negatif, hash, waktu dan kontribusi aturan. Skor 30, 60 dan 80 merupakan awal tingkat medium, high dan critical. Bahasa Indonesia atau domain Indonesia hanya memberi indikasi sasaran pembaca. Pemeriksa dapat memilih `confirm`, `false`, `insufficient`, `note`, `rescan` atau `skip`. Opsi `--decision` dan `--note` mendukung alur noninteraktif. Permintaan rescan membuat sesi baru untuk dilanjutkan secara eksplisit.

Untuk pemantauan integritas, setujui snapshot halaman berizin yang telah diperiksa sebagai kondisi normal. ID pekerjaan dapat dilihat dengan kueri berikut pada basis data lokal.

```sh
sqlite3 storage/database/zeuskiller.db 'SELECT j.id,j.state,c.category FROM scan_jobs j LEFT JOIN classifications c ON c.job=j.id ORDER BY j.id DESC LIMIT 20'
uv run zeuskiller baseline approve JOB_ID
```

Pemindaian berikutnya terhadap URL yang sama membandingkan judul, tujuan dan kosakata. Simpan baseline dari kondisi yang dikenali dan sehat. Bukti teks disimpan dalam tabel SQLite `evidence`. `purge-evidence` menghapus cuplikan, kecocokan, opini dan cache yang melewati `storage.retention_days`. Perintah ini dijalankan operator. Metadata, catatan tinjauan, baseline yang disetujui dan salinan ekspor memiliki siklus penyimpanan tersendiri.

## Ekspor

```sh
uv run zeuskiller export --format csv --output output/terverifikasi.csv
uv run zeuskiller export --format jsonl --raw --output output/kandidat.jsonl
uv run --extra excel zeuskiller export --format xlsx --output output/temuan.xlsx
uv run zeuskiller export --format competition --output output/form.txt
```

Pilih nama berkas baru. Laporan umum mencakup temuan terverifikasi serta temuan terverifikasi yang kemudian ditandai sudah dilaporkan. Kolom `session_mode` mengidentifikasi data demonstrasi. Opsi `--dedup url|content|competition|none` mengatur penggabungan laporan. Ekspor kompetisi memilih temuan terverifikasi dari sesi kompetisi, menyingkirkan bentuk tautan yang tidak memenuhi syarat, lalu membentuk kelompok maksimal 20 baris untuk disalin manusia ke formulir. Panitia mengetahui klaim lintas tim. [Aturan formulir dan duplikat](https://imphnen.dev/hackaton-anti-judol/info)

## Konfigurasi lanjutan

Simpan penggantian sebagian YAML di lokasi sendiri dan tetapkan `ZEUS_CONFIG`. `config/default.yaml` memuat nilai lengkap. `ZEUS_RULES_DIR` dapat menunjuk direktori berisi `allowlist.yaml` dan subdirektori `rules`. Versikan perubahan aturan dan ulangi evaluasi fixture. Nilai `crawler.max_depth: 2` memerlukan ekstra `crawl`. Scrapy mengekstrak tautan tampak dari halaman yang sudah diambil. Semua URL anak melalui pemeriksaan yang sama. Nilai `detection.near_duplicate_threshold: 92` memerlukan ekstra `similarity` dan menandai kemiripan terhadap maksimal 32 halaman terakhir pada host dan sesi yang sama.

AI dinonaktifkan secara bawaan. Untuk API yang diizinkan, isi `ZEUS_AI_PROVIDER` dengan `deepseek` atau `openai-compatible`, tentukan base URL HTTPS dan model yang diberikan penyedia, lalu simpan kunci di `ZEUS_AI_API_KEY`. Beri batas positif pada `ZEUS_AI_MAX_REQUESTS` dan `ZEUS_AI_DAILY_REQUESTS`. Anggaran harian memakai UTC dan satu basis data bersama. Gunakan `--enable-ai` untuk satu sesi atau `ZEUS_AI_ENABLED=true` untuk konfigurasi lokal. Nilai lain tersedia di `config show`. Kegagalan provider dan habisnya kuota mempertahankan penilaian aturan. Untuk mencoba antrean AI secara luring:

```sh
ZEUS_AI_PROVIDER=mock ZEUS_AI_MAX_REQUESTS=3 ZEUS_AI_DAILY_REQUESTS=10 \
  uv run zeuskiller scan --fixtures --enable-ai --plain
```

Renderer opsional ditujukan untuk worker Linux dengan Bubblewrap dan user namespace yang diizinkan. Pasang ekstra `browser` serta Chromium headless dengan `uv run --extra browser playwright install chromium --only-shell`. Aktifkan `browser.enabled` melalui YAML dan jalankan dengan ekstra yang sama. Worker memakai namespace jaringan kosong, direktori sementara, profil Chromium baru dan waktu terbatas. Renderer hanya memiliki dokumen awal serta JavaScript inline. Jalankan uji opt-in di host Linux terkait sebelum pemakaian. Pada macOS, gunakan hasil ekstraksi statis.

```sh
ZEUS_TEST_BROWSER=1 uv run --extra browser pytest -q tests/test_browser.py
```
