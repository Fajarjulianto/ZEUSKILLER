# ZEUSKILLER

ZEUSKILLER adalah alat triase OSINT pasif untuk membantu tim meninjau kandidat
halaman terkait judi online. Aplikasi menyimpan sesi dan bukti secara lokal,
membatasi pemindaian ke host yang diizinkan, dan memisahkan hasil mesin dari
keputusan analis. Hasil klasifikasi adalah petunjuk untuk ditinjau manusia,
bukan kesimpulan final.

> **Catatan kesesuaian fitur:** CLI yang tersedia saat ini tidak memiliki
> perintah `hunt`, `cluster`, `report`, atau `verify-takedown`. Gunakan
> `discover` dan `scan` untuk alur kandidat/pemindaian, `findings` untuk tinjauan,
> serta `export` untuk ekspor. Mesin korelasi klaster tersedia sebagai modul
> Python, tetapi belum menjadi perintah CLI. Aplikasi juga belum membuat
> `storage/reports/dashboard.html`, dossier, atau laporan abuse secara otomatis.
> Jangan menganggap berkas-berkas tersebut tersedia setelah menjalankan CLI.

## Untuk Developer

### Persiapan lingkungan

Proyek memerlukan Python `>=3.12,<3.15` dan memakai `uv` dengan lockfile.
Pasang `uv` sesuai panduan resmi [instalasi uv](https://docs.astral.sh/uv/getting-started/installation/),
lalu dari direktori root proyek:

```sh
uv python install 3.12
uv sync --locked
cp -n .env.example .env
uv run --locked zeuskiller init
uv run --locked zeuskiller doctor
```

`.env.example` menyediakan `DEEPSEEK_API_KEY` kosong. Isi `.env` hanya pada
mesin lokal dan jangan masukkan kunci ke Git, log, atau laporan. Pemindaian
berbasis aturan dan demo fixture dapat dijalankan tanpa kunci. AI dinonaktifkan
secara bawaan; untuk menggunakannya, siapkan kunci dan konfigurasi AI, lalu
aktifkan secara eksplisit pada sesi dengan `--enable-ai`. `--rules-only`
memaksa sesi memakai aturan saja. Lihat `config/default.yaml` untuk nilai
konfigurasi yang benar-benar berlaku.

### Uji, lint, dan pemeriksaan tipe

```sh
uv run --locked pytest -q
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy src
```

Demo pipeline sintetis yang tidak membutuhkan target daring:

```sh
uv run --locked zeuskiller test-fixtures
uv run --locked zeuskiller scan --fixtures --rules-only --plain
```

### Peta arsitektur

| Modul | Tanggung jawab |
|---|---|
| `config.py`, `config/` | Pengaturan, profil, dan aturan pemindaian. |
| `discovery.py` | Kandidat dari impor lokal, fixture, sitemap, dan provider discovery yang tersedia. |
| `security.py`, `crawler.py` | Normalisasi URL, kebijakan host, validasi jaringan, serta pengambilan halaman melalui jalur pemindaian bersama. |
| `enumeration.py`, `fingerprint.py`, `extraction.py` | Utilitas observasi domain pasif, sidik teknis, dan ekstraksi artefak halaman. Tidak semua utilitas ini terhubung ke alur CLI. |
| `detection.py`, `ai.py` | Penilaian berbasis aturan dan integrasi AI opsional. |
| `pipeline.py`, `storage.py` | Antrean dan sesi pemindaian, persistensi SQLite, serta pemulihan pekerjaan. |
| `clustering.py` | Korelasi bukti domain melalui mesin Python; belum diekspos sebagai perintah CLI. |
| `reporting.py`, `dashboard.py` | Ekspor dan tinjauan data; dashboard CLI saat ini berupa tampilan terminal interaktif. |
| `tests/` | Uji unit dan alur, dengan fixture serta transport sintetis. |

## Untuk Cyber Team / Analyst

### Alur kerja OSINT dan bukti dalam enam tahap

1. **Tetapkan otorisasi dan scope.** Catat host yang memang boleh diperiksa.
   Gunakan host sintetis `demo.example` untuk contoh dan pengujian; jangan
   menggantinya dengan host nyata tanpa izin.
2. **Temukan atau siapkan kandidat.** Gunakan `discover` untuk sumber yang
   didukung CLI, atau siapkan daftar lokal dan impor dengan `import`. Simpan
   sumber dan referensi asal agar dapat ditelusuri.
3. **Validasi sebelum meminta halaman.** Buat sesi `scan` dengan scope host
   eksplisit dan anggaran permintaan. Jalankan `--dry-run` terlebih dahulu
   untuk menyimpan antrean tanpa mengirim permintaan jaringan.
4. **Periksa hasil pemindaian.** Pemindaian menyimpan status, klasifikasi dan
   bukti halaman pada penyimpanan lokal. Gunakan `status` untuk sesi dan
   `findings show` untuk membaca satu temuan.
5. **Tinjau dan catat keputusan manusia.** Bandingkan bukti dan konteks;
   gunakan `findings review` untuk menyimpan keputusan serta catatan. Jangan
   menyamakan skor mesin atau korelasi klaster dengan verifikasi pelanggaran.
6. **Ekspor hasil yang telah diverifikasi.** `export` tanpa `--raw` hanya
   memasukkan temuan dengan status tinjauan terverifikasi atau sudah dilaporkan.
   Ekspor kandidat mentah dilakukan terpisah dengan `--raw`.

### Menemukan dan mengimpor kandidat

Daftar lokal TXT berisi satu URL per baris; CSV memerlukan kolom `url`; JSON
berbentuk array; JSONL berisi satu rekaman JSON per baris. Objek JSON/JSONL
dapat memuat konteks sumber.

```sh
uv run --locked zeuskiller import candidates.txt --source inventaris-sintetis --limit 5000
uv run --locked zeuskiller discover --provider mock --limit 100
uv run --locked zeuskiller discover --provider dataset --input candidates.jsonl --limit 100
```

Provider CLI yang memerlukan daftar lokal adalah `dataset`, `inventory`, dan
`file`. Provider sitemap menerima satu sitemap `urlset`; `--scope` dapat
diulang untuk host yang diizinkan:

```sh
uv run --locked zeuskiller discover --provider sitemap \
  --url https://demo.example/sitemap.xml --scope demo.example --budget 5 --limit 100
```

Contoh tersebut memakai domain dokumentasi sintetis. Untuk pekerjaan yang
diotorisasi, gunakan input dan scope yang telah disetujui tim. Jangan
memperluas scope hanya karena suatu host ditemukan sebagai tautan atau
indikator teknis.

### Menjalankan dan melanjutkan pemindaian

Contoh berikut membuat antrean sintetis tanpa permintaan jaringan. Pastikan
semua URL dalam file input termasuk ke host yang dicantumkan dalam `--scope`:

```sh
uv run --locked zeuskiller scan --input candidates.txt \
  --scope demo.example --budget 10 --rules-only --dry-run --profile low-resource
uv run --locked zeuskiller status
```

Untuk pemindaian yang diizinkan, hapus `--dry-run` setelah memastikan scope,
anggaran, sumber, dan konfigurasi. Opsi utama `scan` adalah `--url`,
`--input`, `--scope` (dapat diulang), `--budget`, `--profile`, `--rules-only`,
`--enable-ai`, `--dry-run`, `--session`, `--fixtures`, `--competition`, dan
`--plain`. `--fixtures` adalah mode demonstrasi luring; `--plain` menonaktifkan
dashboard live terminal. `--enable-ai` memerlukan konfigurasi AI yang valid.

Untuk melanjutkan sesi:

```sh
uv run --locked zeuskiller resume SESSION_ID --plain
uv run --locked zeuskiller resume SESSION_ID --extra-budget 5 --extra-seconds 120
```

Nilai `SESSION_ID` berasal dari keluaran `scan` atau `status`. Anggaran tambahan
dan waktu tambahan bersifat eksplisit. Seluruh pengambilan kandidat halaman
harus tetap melalui jalur pemindaian bersama dengan scope, kebijakan jaringan,
dan anggaran yang berlaku.

### Meninjau temuan dan mengekspor

```sh
uv run --locked zeuskiller findings list --limit 50 --after 0
uv run --locked zeuskiller findings show FINDING_ID
uv run --locked zeuskiller findings review FINDING_ID --decision confirm --note "Bukti ditinjau"
uv run --locked zeuskiller stats
```

Keputusan interaktif yang tersedia mencakup `confirm`, `false`, `insufficient`,
`note`, `archive`, `reported`, `rescan`, dan `skip`. `reported` mensyaratkan
temuan sudah dikonfirmasi terlebih dahulu. Keputusan dan catatan analis
disimpan terpisah dari klasifikasi mesin.

```sh
uv run --locked zeuskiller export --format csv --output output/temuan.csv
uv run --locked zeuskiller export --format json --output output/temuan.json
uv run --locked zeuskiller export --format jsonl --raw --output output/kandidat.jsonl
uv run --locked zeuskiller export --format competition --output output/daftar.txt
```

Format yang didukung: `csv`, `json`, `jsonl`, `xlsx`, dan `competition`.
`--dedup` menerima `none`, `url`, `content`, atau `competition`; ekspor mentah
tidak mendukung deduplikasi `content`. `xlsx` memerlukan ekstra `excel`.
Tujuan ekspor harus berupa nama file baru. Perintah `export` adalah perintah
ekspor yang tersedia; CLI tidak menyediakan perintah bernama `report`.

## Untuk Auditor / Juri

### Lokasi dan bentuk keluaran yang benar-benar tersedia

Penyimpanan sesi dan bukti lokal dikonfigurasi melalui `config/default.yaml`,
dengan basis data bawaan `storage/database/zeuskiller.db`. Ekspor CLI secara
bawaan dibuat di `output/`, atau di lokasi yang diberikan melalui `--output`.
Dashboard yang ditampilkan saat pemindaian interaktif adalah tampilan terminal,
bukan file HTML.

Saat ini CLI **tidak** menghasilkan `storage/reports/dashboard.html`,
`dossier_<cluster_id>.md`, `dossier_<cluster_id>.json`, ataupun
`abuse_report_<cluster_id>.txt`. Modul `clustering.py` menyediakan korelasi
sebagai API Python, tetapi belum ada perintah `cluster` maupun generator
dossier/laporan abuse dalam CLI. Penyimpanan lokal untuk hasil tersebut tidak
boleh dianggap sebagai bukti hasil proses.

### Hash dan pengulangan bukti

Modul ekstraksi menyediakan field `raw_html_sha256` dan `replay_curl`, dan
skema SQLite memiliki kolom artefak forensik. Namun, alur CLI `scan` saat ini
tidak menyediakan ekspor atau tampilan auditor untuk field-field tersebut.
Jika database lokal memang memiliki tabel dan rekaman artefak tersebut, baca
nilainya secara luring dengan SQLite:

```sh
sqlite3 storage/database/zeuskiller.db \
  'SELECT url_id, raw_html_sha256, captured_at_utc, replay_curl FROM forensic_artifacts ORDER BY id;'
```

Tabel dapat kosong karena alur CLI belum mengisinya.
Jika sebuah paket bukti yang diserahkan terpisah menyertakan file HTML mentah
dan nilai SHA-256, hash dapat dihitung ulang secara luring:

```sh
shasum -a 256 snapshot.html
```

Pada Linux, gunakan `sha256sum snapshot.html`.
Bandingkan hasilnya dengan `raw_html_sha256` yang tercatat pada paket bukti;
hash yang berbeda berarti file tidak cocok dengan nilai tersebut. Hash hanya
membuktikan kesamaan byte, bukan kebenaran klasifikasi atau waktu pengambilan.

`replay_curl` adalah metadata perintah untuk mereproduksi permintaan, bukan
mekanisme verifikasi yang aman untuk dijalankan tanpa pemeriksaan. Jangan
menjalankannya langsung: hal itu dapat melewati scope, anggaran, dan kontrol
jaringan aplikasi. Pengambilan ulang harus dilakukan hanya jika berizin dan
melalui jalur pemindaian bersama. Saat ini CLI belum menyediakan aksi
pengambilan ulang auditor atau `verify-takedown`; pemeriksaan status takedown
otomatis dan pembuatan laporan takedown belum tersedia. Database dapat
menyimpan observasi takedown yang dimasukkan operator; itu bukan hasil
pemeriksaan otomatis. Jika tersedia, rekaman tersebut dapat dibaca dengan:

```sh
sqlite3 storage/database/zeuskiller.db \
  'SELECT url_id, root_domain, takedown_status, dns_a_records_json, dns_cname_records_json, http_status, evidence_note, checked_at_utc FROM takedown_checks ORDER BY checked_at_utc DESC;'
```

## `.gitignore` dan data lokal

`.env` dan artefak privat tidak boleh masuk commit. Berkas di
`storage/reports/` diabaikan Git, kecuali `storage/reports/.gitkeep` jika
digunakan untuk mempertahankan direktori kosong. Jangan menyimpan kredensial
atau data target nyata pada fixture maupun dokumentasi.

## Dokumentasi terkait

- [Panduan pengguna](docs/USER_GUIDE.md)
- [Arsitektur](docs/ARCHITECTURE.md)
- [Kontrol keamanan](docs/SECURITY.md)
- [Hasil benchmark](docs/BENCHMARKS.md)
- [Catatan implementasi](docs/TASKS.md)
