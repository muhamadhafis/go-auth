# Product Requirements Document — auth-go

## Objective

Menyediakan embeddable Go authentication library berbasis PostgreSQL dengan konfigurasi minimal untuk pemakaian lintas project, mendukung autentikasi default `username`/`email` + `password` dan aktivasi opsional Google Login.

## Functional Requirements

1. **Zero-Config Local Auth:** Registrasi dan login memakai `email` atau `username` (case-insensitive) dengan password hashing Argon2id (format PHC) dan server-side cookie session PostgreSQL (`alexedwards/scs/v2` + `pgxstore`).
2. **Optional Google Login:** Nonaktif secara default; aktif melalui `auth.WithGoogle(...)` atau variabel lingkungan (`auth.NewFromEnv`). Menggunakan Authorization Code + PKCE (`S256`), validasi `state`, dan pemeriksaan `email_verified == true`.
3. **Account Model:** Kolom `username` bersifat opsional (nullable) pada registrasi lokal maupun login pertama via Google; akun Google-first memiliki `HasPassword: false` dan dapat melengkapi `username`/`password` melalui headless API (`SetUsername`, `SetPassword`, `ChangePassword`).
4. **Embeddable & Fine-Tunable:** Menyediakan `http.Handler`, `Middleware`, `RequireAuth`, `UserFromContext`, `ContextWithUser`, headless service methods, lifecycle hooks (`OnRegister`, `OnLogin`, `OnLogout`), `WithErrorHandler`, `WithLogger`, `WithArgon2Params`, `WithPasswordValidator`, `WithSessionStore`, `SessionManager`, dan `MigrationSQL`.
5. **Testing UI:** Binary terpisah di `cmd/demo` menyajikan UI HTML tertanam untuk pengujian registrasi, login, logout, proteksi route, dan Google Login.

## Non-Goals (v1)

- Verifikasi email berbasis SMTP.
- Alur lupa/reset password.
- MFA/TOTP.
- RBAC/permissions dan multi-tenancy.
- JWT access/refresh token.
- Distributed rate limiting internal.
