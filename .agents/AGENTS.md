# AGENTS.md — auth-go

## Project Conventions

- Bahasa dan runtime: Go 1.25+ (`net/http` enhanced routing, `http.CrossOriginProtection`, `log/slog`).
- Arsitektur: embeddable library di root package `auth`; binary testing UI terisolasi di `cmd/demo`.
- Database: PostgreSQL 13+ via `github.com/jackc/pgx/v5/pgxpool`; DDL tertanam pada `migrations/001_init.sql` bersifat idempoten tanpa prefix schema `public.`.
- Formatting: wajib menjalankan `gofmt -w .` setelah perubahan file `.go`.
- Testing: jalankan `go test -race -v ./...` sebelum menyatakan perubahan selesai.
