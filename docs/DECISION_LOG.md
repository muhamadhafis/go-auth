# Decision Log (ADR)

## ADR-001: Server-Side Cookie Session (`alexedwards/scs/v2`) vs JWT

- **Keputusan:** Menggunakan `alexedwards/scs/v2` + `pgxstore` pada v1.
- **Alasan:** Revocation instan di sisi server saat logout, tidak menyimpan token di `localStorage`, dan tidak membutuhkan mekanisme refresh token rotation.

## ADR-002: Kontrak Koneksi `*pgxpool.Pool`

- **Keputusan:** Constructor menerima `*pgxpool.Pool` dari `github.com/jackc/pgx/v5/pgxpool`.
- **Alasan:** Selaras dengan driver PostgreSQL paling umum di Go dan terhubung langsung ke `alexedwards/scs/pgxstore` tanpa lapisan adaptasi tambahan.

## ADR-003: Argon2id Parameter Default & Format PHC

- **Keputusan:** Default `memory = 19456` (19 MiB), `iterations = 2`, `parallelism = 1`, `saltLength = 16`, `keyLength = 32` dalam format PHC (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`).
- **Alasan:** Memenuhi standar minimum OWASP Argon2id dengan jejak memori ringan pada container kecil, dan parameter yang tersimpan di string PHC menjamin hash lama tetap valid ketika parameter dinaikkan melalui `WithArgon2Params`.

## ADR-004: Kolom `username` Nullable & Larangan Karakter `@`

- **Keputusan:** `username` boleh `NULL` (untuk akun Google-first dan registrasi email-only) dengan partial unique index `LOWER(username) WHERE username IS NOT NULL`, serta pola validasi `^[a-zA-Z0-9_.-]{3,32}$`.
- **Alasan:** Mencegah tabrakan namespace antara `username` dan `email` pada satu input `identifier` saat login.

## ADR-005: `SameSite=Lax` & `net/http.CrossOriginProtection`

- **Keputusan:** Cookie sesi menggunakan `HttpOnly: true`, `SameSite: http.SameSiteLaxMode`, `Secure: true` (default) dan seluruh handler dibungkus `net/http.NewCrossOriginProtection()`.
- **Alasan:** `SameSite=Strict` memutus pengiriman cookie saat redirect GET dari Google OAuth2 callback, sedangkan `CrossOriginProtection` bawaan Go 1.25 menolak request mutasi lintas-origin tanpa dependency tambahan.

## ADR-006: Account Linking Satu Arah untuk Google OAuth2

- **Keputusan:** Akun Google yang memiliki `email_verified == true` ditautkan otomatis ke akun lokal dengan email yang sama. Sebaliknya, `POST /register` dengan email milik akun Google-only ditolak dengan `ErrEmailTaken`.
- **Alasan:** Mencegah pengambilalihan akun Google-only oleh pihak lain melalui registrasi password dengan alamat email yang sama; pemilik akun menyetel password melalui `SetPassword` setelah login via Google.
