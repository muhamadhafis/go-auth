# Module Boundary Map

## Root Package (`auth-go` / `package auth`)

- Bertanggung jawab atas seluruh logika autentikasi, hashing Argon2id, penyimpanan PostgreSQL, manajemen sesi SCS, Google OAuth2 + PKCE, dan `http.Handler` / middleware.
- Tidak bergantung pada kode UI, template HTML, atau konfigurasi binary `cmd/demo`.

## Demo Application (`cmd/demo`)

- Binary mandiri untuk pengujian interaktif lokal.
- Mengimpor root package `auth-go` persis seperti project konsumen eksternal dan menanamkan `cmd/demo/ui/index.html` melalui `embed.FS`.

## Integration Test Suite (`tests/`)

- Menguji kontrak publik package `auth-go` secara black-box terhadap PostgreSQL riil menggunakan `DATABASE_URL`.
