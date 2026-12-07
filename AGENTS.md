# AGENTS.md — go-auth

## Project Conventions

- **Module & Runtime:** `github.com/muhamadhafis/go-auth` (`package auth`), Go 1.26+ (`net/http` enhanced routing, `http.CrossOriginProtection`, `log/slog`).
- **Architecture Boundaries:**
  - Root `package auth` is an embeddable library with zero dependencies on UI/HTML templates or `cmd/demo`.
  - Interactive testing console is isolated in `cmd/demo` (embedding `cmd/demo/ui/index.html`).
  - Database layer targets PostgreSQL 13+ via `github.com/jackc/pgx/v5/pgxpool`; embedded DDL in `migrations/001_init.sql` must remain idempotent and never hardcode the `public.` schema prefix.
- **Security Invariants (Never Regress):**
  - Never auto-link OAuth accounts onto local users with `email_verified = FALSE` (Pre-Account Takeover guard).
  - Always rotate and clear sessions (`RenewToken` + `Clear`) and bind `session_version` in `LoginSession`; increment `session_version` on password updates.
  - Keep Argon2id guarded by the per-instance semaphore (`argon2Sem`) and per-instance `dummyPasswordHash` matching `cfg.argon2Params`.
  - Keep `http.CrossOriginProtection` active inside `Middleware` (and standalone `Handler()` without double-checking), plus `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on `/auth/*`.
  - Reject unknown JSON fields (including `role`) on public `/register`; keep `DEMO_ALLOW_ROLE_SWITCH` strictly opt-in (`false` by default) and avoid `innerHTML` in `cmd/demo/ui/index.html`.
- **Documentation Sync:** Any change to exported `With*` options, `Err*` sentinel errors, `AUTH_*` env vars, or HTTP endpoints must update `README.md`, `llms.txt`, and `docs/` (enforced by `doc_sync_test.go`). Keep `AGENTS.md` and `.agents/AGENTS.md` identical.
- **Formatting & Verification:** Always run `gofmt -w .`, `go vet ./...`, and `go test -race -v ./...` before declaring work complete.
