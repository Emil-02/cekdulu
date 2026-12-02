# CekDulu

[![jaga](https://jaga-card.vercel.app/api/badge?owner=Emil-02&repo=cekdulu)](https://jaga-card.vercel.app/r/Emil-02/cekdulu)

[![CI](https://github.com/Emil-02/cekdulu/actions/workflows/ci.yml/badge.svg)](https://github.com/Emil-02/cekdulu/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![spruce](https://gh-spruce.vercel.app/api/badge?repo=Emil-02/cekdulu)](https://gh-spruce.vercel.app/u/Emil-02)

CekDulu adalah proyek open source untuk membantu developer dan masyarakat mengecek potensi penipuan sebelum mempercayai tautan, APK, nomor ponsel, atau rekening yang mencurigakan.

Tujuan proyek ini bukan untuk menuduh seseorang, melainkan memberikan penilaian otomatis yang dibangun dari aturan terbuka, data referensi, dan laporan masyarakat yang telah dimoderasi.

> Bagian dari [amboyy-tools](https://emil-02.github.io/amboyy-tools/): kumpulan tool open source untuk memeriksa kode, aplikasi, dan jaringan sebelum dirilis.

## Fitur utama

- Analisis URL dan domain untuk deteksi phishing, shortener, domain mirip, dan indikator berbahaya.
- Pemeriksaan APK secara statis tanpa mengeksekusi file.
- Normalisasi dan masking nomor HP serta nomor rekening.
- Skor risiko yang dijelaskan dengan alasan manusiawi.
- Laporan masyarakat (dengan bukti foto/PDF), antrean moderasi, dan jalur sanggahan.
- Penyimpanan Postgres/Supabase dengan migrasi otomatis, atau memori untuk uji lokal.
- Mode online: mengikuti pengalihan tautan (membuka shortener) dan mengecek umur domain via RDAP, dengan klien yang aman dari SSRF.
- Bot Telegram: forward pesan mencurigakan atau kirim APK, langsung dapat hasil; bisa melapor lewat percakapan.
- Bot WhatsApp Business Cloud: cek link/nomor/rekening/APK dan lapor lewat chat, dengan verifikasi signature webhook.
- Panel moderator berbasis web di `/admin` (token disimpan hanya di `sessionStorage`).
- Dukungan CLI dan REST API untuk integrasi internal atau produk lokal.

## Struktur proyek

- `cmd/cekdulu` — CLI untuk pengecekan cepat.
- `cmd/cekdulu-api` — API HTTP untuk integrasi.
- `cmd/cekdulu-telegram` — bot Telegram.
- `cmd/cekdulu-whatsapp` — bot WhatsApp Business Cloud (webhook HTTPS).
- `internal/api` — handler HTTP: cek, laporan, sanggahan, moderasi, rate limit, panel `/admin`.
- `web/admin` — sumber aset panel moderator (HTML/CSS/JS murni). Salinannya yang disematkan lewat `go:embed` ada di `internal/api/admin` (keduanya harus sama).
- `internal/telegram` — bot Telegram: ekstraksi link/nomor/rekening dari pesan, format hasil, alur /lapor.
- `internal/whatsapp` — bot WhatsApp: verifikasi HMAC webhook, ekstraksi, format teks, alur lapor.
- `internal/ratelimit` — pembatas permintaan per IP/pengguna.
- `internal/app` — membaca konfigurasi dari environment dan merangkai store, bukti, dan service.
- `internal/check` — service layer yang menggabungkan analisis dan pengecekan.
- `internal/link` — analyzer URL.
- `internal/apk` — analyzer APK statis.
- `internal/phone` — normalisasi nomor HP.
- `internal/account` — normalisasi rekening.
- `internal/report` — model laporan dan moderasi (store memori & Postgres).
- `internal/blob` — penyimpanan file bukti (folder lokal atau Supabase Storage).
- `internal/score` — rule engine untuk skor risiko.
- `rules/` — aturan YAML yang dapat dikustomisasi.
- `supabase/` — migration schema pendukung backend.

## Quick start

CLI `cekdulu` tersedia sebagai binary siap pakai di
[rilis terbaru](https://github.com/Emil-02/cekdulu/releases/latest) (Linux, macOS, Windows).
Langkah di bawah untuk menjalankan seluruh platform dari source.

### 1) Jalankan tes

```bash
go test ./...

# tes store Postgres (database akan dikosongkan)
CEKDULU_TEST_DATABASE_URL="postgres://<user>:<password>@localhost:5432/cekdulu_test" go test ./internal/report/
```

### 2) Gunakan CLI

Pasang CLI tanpa clone dengan `brew install emil-02/tap/cekdulu` (macOS/Linux) atau `go install github.com/Emil-02/cekdulu/cmd/cekdulu@latest`, lalu ganti `go run ./cmd/cekdulu` di bawah dengan `cekdulu`.

```bash
go run ./cmd/cekdulu check link https://example.com

# ikuti pengalihan (mis. bit.ly) dan cek umur domain
go run ./cmd/cekdulu check --online link https://bit.ly/contoh

go run ./cmd/cekdulu check phone 0812xxxx7890

go run ./cmd/cekdulu check account bca 1234567890
```

Jika `DATABASE_URL` dan `CEKDULU_HMAC_KEY` diatur (sama dengan server), CLI juga mencocokkan input dengan laporan masyarakat yang sudah disetujui.

### 3) Jalankan API lokal

Tanpa database (data laporan hilang saat server berhenti):

```bash
CEKDULU_PORT=8080 go run ./cmd/cekdulu-api
curl http://localhost:8080/health
```

Dengan Postgres/Supabase:

```bash
export DATABASE_URL="postgres://<user>:<password>@<host>:5432/<db>"
export CEKDULU_HMAC_KEY="$(openssl rand -hex 32)"          # simpan baik-baik, jangan diganti
export CEKDULU_MODERATORS="emil:$(openssl rand -hex 24)"   # nama:token, pisahkan dengan koma
export CEKDULU_EVIDENCE_DIR=./data/bukti
go run ./cmd/cekdulu migrate                               # atau CEKDULU_MIGRATE=1 saat start
go run ./cmd/cekdulu-api
```

### 4) Jalankan bot Telegram

1. Buat bot lewat [@BotFather](https://t.me/BotFather) (`/newbot`) dan salin token-nya.
2. Jalankan dengan konfigurasi yang sama seperti API (database dan kunci HMAC harus sama agar laporan dari bot muncul di antrean moderator API):

```bash
export TELEGRAM_BOT_TOKEN="123456:ABC..."
go run ./cmd/cekdulu-telegram
```

Bot memakai *long polling*, jadi tidak perlu domain publik atau HTTPS. Cara pakai:

- Kirim atau *forward* pesan berisi link, nomor HP, atau rekening (`bca 1234567890`), maksimal 5 per pesan.
- Kirim file APK (maks. 20 MB, batas Telegram) untuk diperiksa tanpa dijalankan.
- `/lapor` memandu pelaporan: apa yang dilaporkan → kategori (tombol) → kronologi → kerugian. `/status <id>` untuk cek status.
- Di grup, bot hanya merespons perintah: balas pesan mencurigakan dengan `/cek`. Dengan *privacy mode* bawaan Telegram, `/cek` tanpa nama bot bisa tidak sampai bila ada bot lain di grup; pakai `/cek@NamaBot` atau matikan lewat @BotFather → `/setprivacy` (bot tetap mengabaikan pesan selain perintah).

Bot tidak menyimpan isi pesan. Laporan dari bot menyimpan hash ID Telegram pelapor (untuk deteksi spam), bukan ID aslinya. Batas: 20 cek per menit dan 5 laporan per hari per pengguna.

### 5) Jalankan bot WhatsApp

Bot ini memakai [WhatsApp Business Cloud API](https://developers.facebook.com/docs/whatsapp/cloud-api) dari Meta, jadi membutuhkan domain publik dengan HTTPS untuk webhook.

1. Di Meta App Dashboard, aktifkan produk **WhatsApp**, ambil **Access Token** dan **Phone Number ID**, lalu daftarkan webhook URL `https://domain-anda/webhook` dengan `Verify Token` pilihanmu dan field `messages`.
2. Jalankan dengan konfigurasi database/HMAC yang sama dengan API agar laporan masuk ke antrean moderator yang sama:

```bash
export WHATSAPP_ACCESS_TOKEN="EAAG..."
export WHATSAPP_PHONE_NUMBER_ID="1234567890"
export WHATSAPP_VERIFY_TOKEN="verify-token-pilihan-anda"
export WHATSAPP_APP_SECRET="rahasia-app-dari-dashboard"
export WHATSAPP_PORT=8081
go run ./cmd/cekdulu-whatsapp
```

Kirim pesan ke nomor bisnis: link, nomor HP, atau `bca 1234567890` untuk dicek; kirim APK untuk diperiksa tanpa dijalankan. Kata kunci: `cek`, `rekening`, `lapor`, `status <id>`, `bantuan`, `privasi`, `batal`. Alur `lapor` memandu target → kategori (kirim angka) → kronologi → kerugian.

Webhook `GET /webhook` menjawab *challenge* Meta hanya bila `hub.verify_token` cocok. Setiap `POST /webhook` wajib memiliki header `X-Hub-Signature-256` yang sah (HMAC-SHA256 atas body mentah dengan app secret); tanpa itu permintaan ditolak 401. Token, app secret, dan nomor pengirim tidak pernah ditulis ke log — pengirim hanya disimpan sebagai hash HMAC. Batas: 20 cek per menit dan 5 laporan per hari per pengirim.

### 6) Panel moderator

Buka `http://localhost:8080/admin/` (path harus diakhiri `/`). Masukkan salah satu token dari `CEKDULU_MODERATORS`; token disimpan hanya di `sessionStorage`, dikirim sebagai header `Bearer` ke endpoint `/api/v1/admin/...`, dan bisa dihapus lewat tombol **Keluar**. Panel menampilkan statistik, antrean laporan (detail, bukti, setujui/tolak dengan catatan), dan antrean sanggahan (terima/tolak).

### 7) Docker

```bash
docker build -t cekdulu .
docker run -p 8080:8080 --env-file .env cekdulu                  # API (+ panel /admin/)
docker run -p 8081:8081 --env-file .env -e WHATSAPP_PORT=8081 cekdulu cekdulu-whatsapp  # bot WhatsApp
docker run --env-file .env cekdulu cekdulu-telegram              # bot Telegram
```

Image membangun semua biner di `cmd/`, termasuk `cekdulu-whatsapp`.

## Konfigurasi

| Variabel | Keterangan |
|---|---|
| `CEKDULU_PORT` | Port API (default `8080`). |
| `DATABASE_URL` | Koneksi Postgres/Supabase. Kosong = penyimpanan memori. |
| `CEKDULU_MIGRATE` | `1` untuk menerapkan migrasi `supabase/migrations` saat start. |
| `CEKDULU_HMAC_KEY` | Minimal 32 karakter. Wajib untuk laporan nomor HP/rekening; juga dipakai untuk hash kontak pelapor dan IP. Mengganti kunci membuat laporan lama tidak bisa dicocokkan. |
| `CEKDULU_MODERATORS` | Daftar `nama:token` (token minimal 24 karakter). Kosong = endpoint moderasi nonaktif. |
| `CEKDULU_ONLINE` | Mode online untuk cek tautan. Default aktif di API dan bot, nonaktif di CLI (pakai `--online`). |
| `CEKDULU_EVIDENCE_DIR` | Folder penyimpanan file bukti. |
| `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `CEKDULU_EVIDENCE_BUCKET` | Simpan bukti di bucket privat Supabase Storage (default bucket `evidence`). Diutamakan daripada `CEKDULU_EVIDENCE_DIR`. |
| `TELEGRAM_BOT_TOKEN` | Token bot dari @BotFather (hanya untuk `cekdulu-telegram`). |
| `WHATSAPP_ACCESS_TOKEN` | Access token Meta WhatsApp Cloud API (hanya untuk `cekdulu-whatsapp`). |
| `WHATSAPP_PHONE_NUMBER_ID` | Phone Number ID dari Meta App Dashboard. |
| `WHATSAPP_VERIFY_TOKEN` | Token bebas yang dipilih sendiri untuk verifikasi webhook `GET`. |
| `WHATSAPP_APP_SECRET` | App secret untuk memverifikasi `X-Hub-Signature-256` pada `POST /webhook`. Wajib. |
| `WHATSAPP_PORT` | Port webhook WhatsApp (default `8081`). |
| `WHATSAPP_GRAPH_BASE` | Opsional, untuk mengganti base URL Graph API (pengujian/proxy). |
| `CEKDULU_TRUST_PROXY` | `1` jika API berada di belakang reverse proxy yang mengisi `X-Forwarded-For`. |

Tanpa penyimpanan bukti, laporan tetap bisa dikirim tetapi tanpa lampiran.

## API

Semua respons berbentuk JSON. Error: `{"error": "pesan"}`.

| Metode & path | Keterangan |
|---|---|
| `GET /health` | Status server dan fitur yang aktif. |
| `POST /api/v1/check/link` | `{"url": "..."}` |
| `POST /api/v1/check/phone` | `{"phone": "..."}` |
| `POST /api/v1/check/account` | `{"provider": "bca", "number": "..."}` |
| `POST /api/v1/check/apk` | multipart, field `file` (maks. 64 MB). |
| `POST /api/v1/reports` | Kirim laporan (JSON atau multipart dengan file `evidence`, maks. 3 × 5 MB JPG/PNG/WEBP/PDF). |
| `GET /api/v1/reports/{id}` | Status laporan untuk pelapor. |
| `POST /api/v1/appeals` | Sanggah indikator yang sudah tampil. |
| `GET /api/v1/categories` | Daftar kategori penipuan. |
| `GET /api/v1/rules` | Aturan penilaian yang sedang dipakai. |
| `GET /api/v1/stats` | Statistik laporan terverifikasi. |
| `GET /api/v1/blocklist/{domain\|apk}` | Indikator aktif; tambah `?format=txt` untuk teks per baris. |
| `GET /admin` | Alih ke panel moderator (redirect 302 ke `/admin/`). |
| `GET /admin/{path...}` | Aset panel moderator (`index.html`, `admin.css`, `admin.js`). |

Endpoint moderator (header `Authorization: Bearer <token>`):

| Metode & path | Keterangan |
|---|---|
| `GET /api/v1/admin/reports?status=pending` | Antrean laporan (`pending`, `approved`, `rejected`, `all`; `limit`, `offset`). |
| `GET /api/v1/admin/reports/{id}` | Detail laporan, termasuk jumlah laporan dari pelapor yang sama dalam 24 jam. |
| `POST /api/v1/admin/reports/{id}/approve` atau `/reject` | Body opsional `{"note": "..."}`. |
| `GET /api/v1/admin/reports/{id}/evidence/{evidence_id}` | Unduh file bukti. |
| `GET /api/v1/admin/appeals?status=pending` | Antrean sanggahan. |
| `POST /api/v1/admin/appeals/{id}/accept` atau `/reject` | Diterima = indikator dihapus dari hasil cek. |

Contoh mengirim laporan:

```bash
curl -X POST http://localhost:8080/api/v1/reports \
  -F kind=phone -F value=0812xxxx7890 -F category=impersonation \
  -F "description=Mengaku kurir dan mengirim APK undangan lewat WhatsApp." \
  -F loss_amount=250000 -F evidence=@tangkapan-layar.png
```

`kind` bisa `phone`, `account` (tambah `provider`), `domain`/`link` (isi tautan atau domain), atau `apk` (SHA-256). Laporan baru memengaruhi skor setelah disetujui moderator. Kirim laporan dan sanggahan dibatasi 10 per jam per IP, cek dibatasi 60 per menit per IP.

## Privacy dan etika

- Nomor HP dan rekening diproses dengan HMAC dan ditampilkan dalam bentuk yang sudah dimasking.
- Domain dan hash APK bisa menjadi indikator publik, tetapi tetap di bawah proses moderasi sebelum ditampilkan ke publik luas.
- Proyek ini dibuat untuk membantu verifikasi, bukan untuk menyalahkan atau menebar stigma.

## Panel moderator

Jalankan API dengan `CEKDULU_MODERATORS` seperti pada bagian konfigurasi. Di terminal moderator, atur `CEKDULU_MODERATOR_TOKEN` ke token milik moderator tersebut dan jalankan `go run ./cmd/cekdulu-moderator`. Untuk API jarak jauh, atur `CEKDULU_API_URL` ke URL HTTPS layanan. Default API lokal adalah `http://127.0.0.1:8080`.

Buka alamat loopback yang dicetak terminal, lalu masuk dengan pengguna `moderator` dan sandi sesi yang tercetak. Pilih laporan pada antrean, periksa deskripsi dan unduh bukti, lalu setujui atau tolak dengan catatan opsional. Token API hanya digunakan oleh proses lokal. Tutup proses untuk mengakhiri sesi.

## Roadmap

- Menyempurnakan data referensi domain dan APK yang sering dipakai scam.
- Notifikasi laporan baru ke moderator lewat Telegram.
- Ekspor dan pencarian laporan dari panel moderator.
- Menambahkan dashboard komunitas dan pencarian laporan.

## Lisensi

[MIT](LICENSE) © 2026 Emil Rahmat
