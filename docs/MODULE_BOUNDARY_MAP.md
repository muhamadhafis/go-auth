# Module Boundary Map

## Root Package (`github.com/muhamadhafis/go-auth` / `package auth`)

- Owns all authentication logic, Argon2id hashing, password policies, PostgreSQL storage, SCS session management, Google OAuth2 + PKCE, RBAC middleware, and `http.Handler`.
- Has zero dependencies on HTML templates, UI code, or `cmd/demo`.

## Demo Application (`cmd/demo`)

- Standalone binary for interactive local verification.
- Imports the root `github.com/muhamadhafis/go-auth` package like any external consumer and embeds `cmd/demo/ui/index.html` via `//go:embed`.

## Integration Test Suite (`tests/`)

- Black-box tests verifying the public package contract against a real PostgreSQL instance configured via `DATABASE_URL`.
