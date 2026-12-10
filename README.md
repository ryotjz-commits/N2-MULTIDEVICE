# N2 Multi-Device — Backend Foundation v1

Paket tahap pertama untuk membangun API multi-perangkat berbasis Cloudflare Workers + D1. Ini adalah backend fondasi baru, bukan pengganti langsung Worker produksi NOVIA HOME V4.

## Arsitektur
- Satu akun pemilik dapat mendaftarkan banyak ESP32.
- Setiap perangkat memiliki UUID, konfigurasi Blynk, dan `device_token` unik.
- Token perangkat hanya ditampilkan sekali saat pendaftaran; database menyimpan SHA-256 token.
- Blynk Auth Token dienkripsi AES-GCM di D1 menggunakan `DEVICE_ENCRYPTION_KEY`.
- Dashboard menggunakan session Bearer token. Token Blynk tidak pernah dikirim ke browser.

## Deploy Cloudflare
1. Buat database D1 bernama `n2-multidevice`.
2. Salin `wrangler.toml.example` menjadi `wrangler.toml`, isi `database_id` dan origin GitHub Pages.
3. Jalankan migrasi: `npx wrangler d1 migrations apply n2-multidevice --remote` (atau `wrangler d1 execute` dengan file SQL).
4. Pasang secret:
   - `npx wrangler secret put SETUP_SECRET` — string acak panjang untuk setup akun pertama.
   - `npx wrangler secret put DEVICE_ENCRYPTION_KEY` — string acak panjang, simpan cadangan aman; jangan diganti tanpa migrasi ulang token Blynk terenkripsi.
5. Deploy: `npx wrangler deploy`.
6. Uji `GET /api/health` dari origin yang diizinkan.

## Endpoint v1
Semua endpoint selain login/setup memerlukan `Authorization: Bearer <session_token>`.

| Method | Endpoint | Kegunaan |
|---|---|---|
| GET | `/api/health` | Pemeriksaan layanan |
| POST | `/api/auth/setup` | Membuat akun pemilik pertama (setup secret) |
| POST | `/api/auth/login` | Login |
| GET | `/api/auth/me` | Validasi sesi |
| POST | `/api/auth/logout` | Logout |
| GET | `/api/devices` | Daftar perangkat akun |
| POST | `/api/devices` | Daftarkan perangkat + token perangkat |
| GET | `/api/devices/:id/status` | Baca online dan V0–V3 |
| POST | `/api/devices/:id/control` | Kontrol channel 0–3 |
| DELETE | `/api/devices/:id` | Soft-delete perangkat |

### Setup akun pertama
`POST /api/auth/setup` body:
```json
{"username":"pemilik","password":"minimal-10-karakter","setup_secret":"SECRET_WORKER"}
```
Setup otomatis ditolak jika sudah ada satu akun. Buat akun hanya melalui HTTPS.

### Tambah ESP32
`POST /api/devices` body:
```json
{"name":"Rumah Utama","location":"Ruang keluarga","blynk_base_url":"https://sgp1.blynk.cloud","blynk_token":"BLYNK_DEVICE_AUTH_TOKEN"}
```
Simpan `device_token` yang dikembalikan ke tempat aman. Endpoint pendaftaran ini hanya untuk pemilik yang sudah login. Token perangkat belum dipakai untuk mengautentikasi telemetri ESP32 pada fase ini; disediakan sebagai identitas/credential unik untuk fase firmware berikutnya.

### Kontrol
`POST /api/devices/<uuid>/control` body:
```json
{"channel":0,"value":1}
```
Channel 0–3 dipetakan ke V0–V3. Pastikan konfigurasi datastream Blynk sesuai sebelum pengujian.

## Status kesiapan dan batasan
- Worker telah ditulis untuk API akun, registrasi multi-device, status, dan kontrol Blynk.
- SQL D1 dan konfigurasi Wrangler contoh disertakan.
- Belum diuji pada akun Cloudflare/Blynk pengguna karena kredensial dan database produksi tidak tersedia di sini.
- Belum mencakup timer, schedule, automations, firmware ESP32, OTA, rate limiting, email recovery, dan dashboard UI N2.
- `device_token` per ESP32 saat ini diterbitkan dan di-hash, tetapi autentikasi request perangkat (telemetri/device-to-cloud) akan diaktifkan pada tahap firmware/ingestion berikutnya.
- Origin CORS bukan pengganti autentikasi; seluruh endpoint privat tetap memvalidasi session.
- Sebelum produksi: tambahkan rate limiting untuk login/setup, kebijakan backup D1, rotasi/recovery session, logging aman, dan uji integrasi end-to-end.

## Migrasi dashboard
Jangan arahkan dashboard NOVIA HOME V4 ke API baru dulu. Kontrak lama `/api/status` dan `/api/control` berbeda dengan kontrak multi-device `/api/devices/:id/status` dan `/api/devices/:id/control`. Dashboard N2 akan dibuat setelah Worker + D1 diuji.
