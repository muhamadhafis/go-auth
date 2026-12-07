# Execution Workflow — auth-go

1. Inisialisasi repository Git, Docker PostgreSQL, dan dokumentasi standar workspace.
2. Instalasi dependency Go dan pembuatan migrasi SQL tertanam.
3. Implementasi core package (`errors.go`, `password.go`, `options.go`, `store.go`, `auth.go`).
4. Implementasi Google OAuth2 PKCE dan HTTP layer (`oauth_google.go`, `http.go`).
5. Implementasi demo server dan testing UI (`cmd/demo`).
6. Pembuatan dan eksekusi unit test serta PostgreSQL integration test.
