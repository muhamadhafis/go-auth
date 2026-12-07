# Shared Services & Extension Points

## Internal Components (`package auth`)

- **Argon2id Hasher (`password.go`):** Encode/decode PHC string, constant-time compare, dan dummy hash untuk mitigasi timing attack.
- **PostgreSQL Repository (`store.go`):** Implementasi `userRepository` di atas `*pgxpool.Pool` dengan migrasi SQL tertanam.
- **Google OAuth2 Provider (`oauth_google.go`):** Authorization Code + PKCE (`S256`) dan panggilan Google OIDC UserInfo.

## Public Extension Points

- `WithGoogle(GoogleConfig)` — mengaktifkan Google Login.
- `WithOnRegister`, `WithOnLogin`, `WithOnLogout` — lifecycle hooks dengan metadata `AuthEvent` dan `OAuthProfile`.
- `WithErrorHandler(ErrorHandlerFunc)` — kustomisasi format response error pada semua handler dan `RequireAuth`.
- `WithArgon2Params(Argon2Params)` & `WithPasswordValidator(func(string) error)` — penyesuaian kebijakan hash dan password.
- `WithSessionStore(scs.Store)` & `SessionManager()` — penggantian storage sesi atau penyesuaian konfigurasi SCS.
- `WithLogger(*slog.Logger)` — integrasi structured logging.
- `ContextWithUser(ctx, u)` — injeksi mock user pada unit test aplikasi konsumen.
- `MigrationSQL()` — pengambilan SQL migrasi mentah untuk migration tool eksternal.
