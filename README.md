# go-auth

[![Go Reference](https://pkg.go.dev/badge/github.com/muhamadhafis/go-auth.svg)](https://pkg.go.dev/github.com/muhamadhafis/go-auth)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![CI](https://github.com/muhamadhafis/go-auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/muhamadhafis/go-auth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Embeddable, PostgreSQL-backed authentication and role-based access control (RBAC) for Go.**

`go-auth` (`package auth`) drops straight into any Go HTTP service—`net/http`, Chi, Gin, Echo, or HTMX/Templ—giving you hardened server-side sessions, Argon2id password hashing, configurable password policies, hierarchical RBAC, and optional Google OAuth2 + PKCE without SaaS lock-in or JWT refresh-token boilerplate.

---

## Table of Contents

- [Why `go-auth`?](#why-go-auth)
- [Using with AI Coding Agents](#using-with-ai-coding-agents)
- [Requirements](#requirements)
- [Architecture & Request Flow](#architecture--request-flow)
- [Quick Start (Zero-Config)](#quick-start-zero-config)
- [Interactive Demo Console (`cmd/demo`)](#interactive-demo-console-cmddemo)
- [HTTP Endpoints (`a.Handler()`)](#http-endpoints-ahandler)
- [Option Cheat Sheet](#option-cheat-sheet)
- [Configuration & Customization](#configuration--customization)
  - [1. Environment Variables (`NewFromEnv`)](#1-environment-variables-newfromenv)
  - [2. Password Policy](#2-password-policy)
  - [3. Roles & Hierarchical RBAC](#3-roles--hierarchical-rbac)
  - [4. Google OAuth2 + PKCE](#4-google-oauth2--pkce)
  - [5. Lifecycle Hooks](#5-lifecycle-hooks)
  - [6. Custom Error Handler & Sentinel Errors](#6-custom-error-handler--sentinel-errors)
  - [7. Sessions, Cookies, Redis Store & Argon2id Tuning](#7-sessions-cookies-redis-store--argon2id-tuning)
  - [8. Framework Recipes (`net/http`, Chi, Gin, Echo)](#8-framework-recipes-nethttp-chi-gin-echo)
  - [9. Headless API, External Migrations & Unit Testing](#9-headless-api-external-migrations--unit-testing)
- [Security Model & Production Checklist](#security-model--production-checklist)
- [Troubleshooting & Common Pitfalls](#troubleshooting--common-pitfalls)
- [Running Tests](#running-tests)
- [Additional Documentation](#additional-documentation)
- [License](#license)

---

## Why `go-auth`?

- **Zero-config start:** Pass an existing `*pgxpool.Pool`, call `Migrate(ctx)`, mount `Handler()` + `Middleware()`, and you have secure cookie-session auth in ~25 lines.
- **Instant revocation:** Server-side PostgreSQL sessions plus `session_version` tracking immediately invalidate active sessions on all other devices whenever a user logs out or changes their password.
- **Hardened defaults:**
  - OWASP-aligned **Argon2id** (PHC format) guarded by a `GOMAXPROCS`-sized concurrency semaphore (anti-OOM) and a per-instance dummy hash (prevents timing enumeration even with custom `WithArgon2Params`).
  - **Pre-Account Takeover (Pre-ATO) protection:** Google OAuth2 never auto-links onto unverified local password accounts (`ErrAccountLinkBlocked`).
  - **Session rotation & isolation:** Every login runs `RenewToken` + `Clear` so stale session keys never bleed across user switches.
  - **Automatic CSRF & security headers:** `Middleware` enforces `http.CrossOriginProtection` across all wrapped routes, and `/auth/*` sets `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Flexible RBAC:** Supports both exact-role matching (`RequireRoles`) and tiered hierarchies (`WithRoleHierarchy` + `RequireMinRole`) with zero hardcoded role names.

### Non-Goals (v1)

`go-auth` stays intentionally lean. Out of scope for v1:
- SMTP email verification and self-service forgot/reset password flows
- MFA / TOTP / Passkeys
- JWT access/refresh tokens
- Multi-tenancy and fine-grained permission matrices
- Built-in distributed HTTP rate limiting (enforce at your reverse proxy or edge middleware)

---

## Using with AI Coding Agents

This repository ships machine-readable guides so LLM coding agents (**Antigravity**, **Claude Code**, **Codex**, **Cursor**, **Copilot**, **Gemini CLI**) can integrate `go-auth` accurately without hallucinating method names or security pitfalls:

- **Single-file complete LLM reference (`llmstxt.org`):** [llms.txt](llms.txt)
  - Raw URL for agent prompts/docs indexing:
    ```text
    https://raw.githubusercontent.com/muhamadhafis/go-auth/master/llms.txt
    ```
- **Portable Agent Skill:** [skills/go-auth/SKILL.md](skills/go-auth/SKILL.md) — copy into your workspace skills directory (e.g. `.agents/skills/go-auth/SKILL.md`) so your coding agent automatically applies `go-auth` security guardrails whenever it integrates auth.
- **Contributor agent instructions:** [AGENTS.md](AGENTS.md) — loaded automatically when modifying this repository.

---

## Requirements

- **Go 1.26+** (required by `go.mod`, `golang.org/x/crypto`, `golang.org/x/oauth2`, and `net/http.CrossOriginProtection`)
- **PostgreSQL 13+** (uses `gen_random_uuid()`, accessed via `github.com/jackc/pgx/v5/pgxpool`)

---

## Architecture & Request Flow

```mermaid
flowchart LR
    Req["HTTP Request"] --> CSRF["a.Middleware: CrossOriginProtection (CSRF)"]
    CSRF -->|"Cross-site unsafe method"| R403["403 Forbidden"]
    CSRF --> SCS["SCS LoadAndSave (PostgreSQL / Custom Store)"]
    SCS -->|"No session cookie"| NextPublic["Next Handler (anonymous)"]
    SCS -->|"Has auth_user_id"| DB["Load auth_users row + check session_version"]
    DB -->|"Deleted or version mismatch"| Revoke["Destroy Session -> anonymous"]
    DB -->|"Valid"| Ctx["Attach *auth.User to Context"]
    Ctx --> Gate{"RequireAuth / RequireRoles / RequireMinRole"}
    Gate -->|"Unauthenticated"| R401["401 Unauthorized"]
    Gate -->|"Role insufficient"| R403B["403 Forbidden"]
    Gate -->|"Authorized"| Handler["Application Handler (UserFromContext)"]
```

---

## Quick Start (Zero-Config)

Install the module:

```bash
go get github.com/muhamadhafis/go-auth
```

Embed it into a standard `net/http` server:

```go
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"

	auth "github.com/muhamadhafis/go-auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	ctx := context.Background()

	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	// Secure defaults: Argon2id, 12-char min password, Secure HttpOnly SameSite=Lax cookies.
	// Pass auth.WithCookieSecure(false) ONLY for local HTTP development.
	a, err := auth.New(pool)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	// Idempotently creates auth_users, auth_oauth_accounts, and sessions tables.
	if err := a.Migrate(ctx); err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
	mux.Handle("GET /api/profile", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.UserFromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"user": user})
	})))

	log.Fatal(http.ListenAndServe(":8080", a.Middleware(mux)))
}
```

---

## Interactive Demo Console (`cmd/demo`)

Run the isolated local workbench (`cmd/demo/ui/index.html`, adaptive Light/Dark UI) to test registration, login, live password policy checklists, Google OAuth2, role hierarchy probes, and raw HTTP responses:

```bash
cp .env.example .env
docker compose up -d
go run ./cmd/demo
```

Open **`http://localhost:8080`**.

> **Warning:** `.env.example` sets `DEMO_ALLOW_ROLE_SWITCH=true` so you can click tiers (`staff → supervisor → manager → director → admin`) in the demo UI and test `/api/manager` and `/api/audit` live. Never expose a self-service role switcher in production.

---

## HTTP Endpoints (`a.Handler()`)

Assuming `a.Handler()` is mounted at `/auth/`:

| Method & Path | Description | Success |
| :--- | :--- | :--- |
| `POST /auth/register` | Register local user (`email`, optional `username`, `password`) and start a session. Rejects unknown fields (including `role`). | `201 Created` |
| `POST /auth/login` | Sign in with case-insensitive `identifier` (`email` or `username`) and `password`. | `200 OK` |
| `POST /auth/logout` | Destroy server-side session and invoke `OnLogout`. | `200 OK` |
| `GET /auth/me` | Return the active `user`, or `401` if unauthenticated/revoked. | `200 OK` |
| `GET /auth/providers` | Report active auth providers (`{"password": true, "google": false}`). | `200 OK` |
| `GET /auth/google/login` | Start Google OAuth2 + PKCE (`S256`) flow (`404` when disabled). | `302 Found` |
| `GET /auth/google/callback` | Validate state, exchange code, enforce `email_verified`, and redirect (`404` when disabled). | `302 Found` |

Example `POST /auth/register` response (`201 Created`):

```json
{
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "username": "alice",
    "email": "alice@example.com",
    "email_verified": false,
    "role": "user",
    "has_password": true,
    "created_at": "2026-12-07T10:00:00Z",
    "updated_at": "2026-12-07T10:00:00Z"
  }
}
```

---

## Option Cheat Sheet

All 19 options accepted by `auth.New(pool, opts...)` and `auth.NewFromEnv(pool, opts...)`:

| Option | Default | Effect |
| :--- | :--- | :--- |
| `WithGoogle(cfg)` | disabled | Enables Google OAuth2 + PKCE sign-in. |
| `WithSuccessRedirect(path)` | `"/"` | Post-OAuth redirect path on success. |
| `WithErrorRedirect(path)` | `"/?auth_error=1"` | Post-OAuth redirect path on failure. |
| `WithCookieSecure(bool)` | `true` | Controls the cookie `Secure` flag (`false` for HTTP localhost only). |
| `WithCookieName(name)` | `"auth_session"` | Overrides the session cookie name (e.g. `"__Host-session"`). |
| `WithSessionLifetime(d)` | `7 * 24h` | Maximum absolute session lifetime. |
| `WithIdleTimeout(d)` | `24h` | Sliding inactivity timeout (`0` disables sliding writes). |
| `WithSessionStore(store)` | `pgxstore` | Replaces PostgreSQL session storage (e.g. with Redis). |
| `WithTrustedOrigins(origins...)` | none | Origins allowed through `http.CrossOriginProtection`. |
| `WithArgon2Params(params)` | `19 MiB, t=2, p=1` | Tunes Argon2id hashing cost for new hashes and dummy hash. |
| `WithPasswordPolicy(policy)` | `12–128 chars` | Sets min/max length and uppercase/digit/symbol toggles. |
| `WithPasswordValidator(fn)` | `PasswordPolicy.Validate` | Replaces password validation with custom Go logic. |
| `WithDefaultRole(role)` | `"user"` (or lowest tier) | Role assigned on public register and first Google login. |
| `WithRoleHierarchy(roles...)` | none | Ordered roles from lowest to highest for `RequireMinRole` and `SetRole`. |
| `WithErrorHandler(fn)` | JSON `{"error": ...}` | Customizes error responses across handlers and middleware. |
| `WithLogger(logger)` | `slog.Default()` | Sets structured logger for internal warnings and errors. |
| `WithOnRegister(fn)` | `nil` | Hook invoked after a new user row commits. |
| `WithOnLogin(fn)` | `nil` | Hook invoked after a session is created on register/login/OAuth. |
| `WithOnLogout(fn)` | `nil` | Hook invoked after a session is destroyed on logout. |

---

## Configuration & Customization

### 1. Environment Variables (`NewFromEnv`)

`NewFromEnv` parses `AUTH_*` environment variables first; explicit `opts...` passed in Go code override environment settings:

```go
a, err := auth.NewFromEnv(pool, auth.WithLogger(logger))
```

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `AUTH_COOKIE_SECURE` | `true` | Set `false` only for local HTTP development without TLS. |
| `AUTH_TRUSTED_ORIGINS` | *(empty)* | Comma-separated origins allowed by `http.CrossOriginProtection`. |
| `AUTH_PASSWORD_MIN_LENGTH` | `12` | Minimum Unicode rune count for new passwords (max `128`). |
| `AUTH_PASSWORD_REQUIRE_UPPER` | `false` | Require at least one uppercase letter (`A–Z`). |
| `AUTH_PASSWORD_REQUIRE_DIGIT` | `false` | Require at least one digit (`0–9`). |
| `AUTH_PASSWORD_REQUIRE_SYMBOL` | `false` | Require at least one punctuation or symbol character. |
| `AUTH_GOOGLE_CLIENT_ID` | *(empty)* | Google OAuth2 Client ID (must be set with Secret & Redirect URL). |
| `AUTH_GOOGLE_CLIENT_SECRET` | *(empty)* | Google OAuth2 Client Secret. |
| `AUTH_GOOGLE_REDIRECT_URL` | *(empty)* | Full callback URL registered in Google Cloud Console. |

---

### 2. Password Policy

`Register`, `SetPassword`, and `ChangePassword` enforce **12–128 characters** by default (`Authenticate` does not re-apply the policy so existing users are never locked out when you tighten rules later).

```go
a, err := auth.New(
	pool,
	auth.WithPasswordPolicy(auth.PasswordPolicy{
		MinLength:        14,
		MaxLength:        128,
		RequireUppercase: true,
		RequireDigit:     true,
		RequireSymbol:    true,
	}),
)
```

For custom rules (e.g. checking a leaked-password list), use `WithPasswordValidator`:

```go
a, err := auth.New(
	pool,
	auth.WithPasswordValidator(func(password string) error {
		if err := auth.DefaultPasswordPolicy().Validate(password); err != nil {
			return err
		}
		if strings.Contains(strings.ToLower(password), "companyname") {
			return errors.New("password cannot contain the company name")
		}
		return nil
	}),
)
```

---

### 3. Roles & Hierarchical RBAC

Every account has a `role` column (default `"user"`). Public registration and Google login **always** assign the server default role and reject any client-supplied `role` field.

```go
a, err := auth.New(
	pool,
	// New signups automatically receive "staff" unless WithDefaultRole(...) is set.
	auth.WithRoleHierarchy("staff", "supervisor", "manager", "director", "admin"),
)

// Exact role match (403 for any other role):
mux.Handle("GET /api/audit", a.RequireRoles("supervisor", "director")(auditHandler))

// Tiered minimum role (allows manager, director, and admin):
mux.Handle("GET /api/approval", a.RequireMinRole("manager")(approvalHandler))
```

Update a user's role from an admin-authorized handler:

```go
updated, err := a.SetRole(r.Context(), targetUserID, "manager")
```

Role changes take effect immediately on the user's next request because `Middleware` loads the user record from PostgreSQL.

---

### 4. Google OAuth2 + PKCE

Google Login is disabled by default (`GET /auth/google/*` returns `404`). Enable it via `WithGoogle` or `AUTH_GOOGLE_*` env vars:

```go
a, err := auth.New(
	pool,
	auth.WithGoogle(auth.GoogleConfig{
		ClientID:     os.Getenv("AUTH_GOOGLE_CLIENT_ID"),
		ClientSecret: os.Getenv("AUTH_GOOGLE_CLIENT_SECRET"),
		RedirectURL:  "https://app.example.com/auth/google/callback",
	}),
	auth.WithSuccessRedirect("/dashboard"),
	auth.WithErrorRedirect("/login?error=oauth"),
)
```

Built-in OAuth2 defenses:
- **PKCE (`S256`)** + 256-bit one-time `state` with 10-minute expiration stored in the server-side session.
- Rejects Google profiles where `email_verified != true` (`ErrEmailNotVerified`).
- **Pre-Account Takeover guard:** Refuses to auto-link onto an existing unverified local account (`ErrAccountLinkBlocked`).
- Google-first accounts start with `HasPassword: false` and `EmailVerified: true`; users can later add local credentials via `SetUsername` and `SetPassword`.

---

### 5. Lifecycle Hooks

```go
a, err := auth.New(
	pool,
	auth.WithOnRegister(func(ctx context.Context, ev auth.AuthEvent) error {
		// ev.Provider is auth.ProviderPassword or auth.ProviderGoogle.
		// On first Google signup, ev.Profile carries Name and AvatarURL.
		return createAppProfile(ctx, ev.User.ID, ev.Profile)
	}),
	auth.WithOnLogin(func(ctx context.Context, ev auth.AuthEvent) error {
		logger.Info("user signed in", "user_id", ev.User.ID, "provider", ev.Provider)
		return nil
	}),
	auth.WithOnLogout(func(ctx context.Context, userID string) error {
		logger.Info("user signed out", "user_id", userID)
		return nil
	}),
)
```

---

### 6. Custom Error Handler & Sentinel Errors

Override the default `{"error": "..."}` JSON response across all handlers and middleware:

```go
a, err := auth.New(
	pool,
	auth.WithErrorHandler(func(w http.ResponseWriter, r *http.Request, err error) {
		switch {
		case errors.Is(err, auth.ErrUnauthenticated):
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		case errors.Is(err, auth.ErrForbidden):
			http.Error(w, "Access denied", http.StatusForbidden)
		default:
			http.Error(w, "Request failed", http.StatusBadRequest)
		}
	}),
)
```

Sentinel errors (always match with `errors.Is`):

| Sentinel Error | Default HTTP Status | Meaning |
| :--- | :--- | :--- |
| `ErrInvalidInput` | `400 Bad Request` | Validation error, malformed JSON, or unknown JSON field |
| `ErrInvalidCredentials` | `401 Unauthorized` | Wrong identifier/password or password login on Google-only account |
| `ErrUnauthenticated` | `401 Unauthorized` | Missing, expired, or revoked session |
| `ErrForbidden` | `403 Forbidden` | Authenticated user lacks required role |
| `ErrGoogleDisabled` | `404 Not Found` | Google route called while Google OAuth2 is disabled |
| `ErrUserNotFound` | `404 Not Found` | User UUID or identifier not found |
| `ErrEmailTaken` | `409 Conflict` | Email already registered |
| `ErrUsernameTaken` | `409 Conflict` | Username already taken (case-insensitive) |
| `ErrAccountLinkBlocked` | `409 Conflict` | OAuth auto-link blocked because existing local account is unverified |
| `ErrEmailNotVerified` | *(logged + redirect)* | Google returned `email_verified: false` |
| `ErrOAuthStateMismatch` | *(logged + redirect)* | Missing, mismatched, replayed, or expired OAuth state |

---

### 7. Sessions, Cookies, Redis Store & Argon2id Tuning

```go
a, err := auth.New(
	pool,
	auth.WithCookieName("__Host-session"),
	auth.WithCookieSecure(true),
	auth.WithSessionLifetime(14 * 24 * time.Hour),
	auth.WithIdleTimeout(12 * time.Hour),
	auth.WithSessionStore(redisStore), // any github.com/alexedwards/scs/v2 Store
	auth.WithArgon2Params(auth.Argon2Params{
		Memory:      65536, // 64 MiB
		Iterations:  3,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}),
	auth.WithLogger(slog.Default()),
)
```

For cross-domain SPA frontends over HTTPS:

```go
a, err := auth.New(
	pool,
	auth.WithTrustedOrigins("https://web.example.com"),
)
a.SessionManager().Cookie.SameSite = http.SameSiteNoneMode
```

---

### 8. Framework Recipes (`net/http`, Chi, Gin, Echo)

#### Chi (`github.com/go-chi/chi/v5`)

Chi uses standard `func(http.Handler) http.Handler` natively:

```go
r := chi.NewRouter()
r.Use(a.Middleware)

r.Mount("/auth", a.Handler())
r.With(a.RequireAuth).Get("/api/profile", profileHandler)
r.With(a.RequireMinRole("manager")).Get("/api/approval", approvalHandler)
```

#### Gin (`github.com/gin-gonic/gin`)

> **CRITICAL:** Always wrap the outer `*gin.Engine` with `a.Middleware(r)`. **Never** wrap `a.Middleware` inside a per-route Gin middleware that calls `c.Next()` after an inner dummy handler exits—`scs/v2` commits session cookies when the wrapped `http.Handler` returns, so an inner wrapper will silently drop `Set-Cookie` headers!

```go
r := gin.New()
r.Any("/auth/*path", gin.WrapH(http.StripPrefix("/auth", a.Handler())))

requireRole := func(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := auth.UserFromContext(c.Request.Context())
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": auth.ErrUnauthenticated.Error()})
			return
		}
		for _, allowed := range roles {
			if strings.EqualFold(user.Role, allowed) {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": auth.ErrForbidden.Error()})
	}
}

r.GET("/api/audit", requireRole("supervisor", "director"), func(c *gin.Context) {
	user, _ := auth.UserFromContext(c.Request.Context())
	c.JSON(http.StatusOK, gin.H{"user": user})
})

// Wrap the entire Gin engine so CSRF + SCS session LoadAndSave surround every request properly.
srv := &http.Server{Addr: ":8080", Handler: a.Middleware(r)}
log.Fatal(srv.ListenAndServe())
```

#### Echo (`github.com/labstack/echo/v4`)

Like Gin, wrap the outer `*echo.Echo` (which implements `http.Handler`) with `a.Middleware(e)`:

```go
e := echo.New()
e.Any("/auth/*", echo.WrapHandler(http.StripPrefix("/auth", a.Handler())))
e.GET("/api/profile", func(c echo.Context) error {
	user, ok := auth.UserFromContext(c.Request().Context())
	if !ok {
		return c.JSON(http.StatusUnauthorized, map[string]string{"error": auth.ErrUnauthenticated.Error()})
	}
	return c.JSON(http.StatusOK, map[string]any{"user": user})
})

srv := &http.Server{Addr: ":8080", Handler: a.Middleware(e)}
log.Fatal(srv.ListenAndServe())
```

---

### 9. Headless API, External Migrations & Unit Testing

Call core service methods directly from custom handlers (HTMX, Templ, GraphQL, CLI):

```go
user, err := a.Register(ctx, auth.RegisterInput{
	Username: "alice",
	Email:    "alice@example.com",
	Password: "a-strong-passphrase",
})
user, err = a.Authenticate(ctx, "alice", "a-strong-passphrase")
err = a.LoginSession(ctx, user.ID) // requires SCS session loaded in ctx (via a.Middleware)
err = a.LogoutSession(ctx)

user, err = a.SetUsername(ctx, user.ID, "alice_new")
user, err = a.SetRole(ctx, user.ID, "manager")
err = a.SetPassword(ctx, user.ID, "brand-new-passphrase")
err = a.ChangePassword(ctx, user.ID, "old-passphrase", "new-passphrase")
```

> **Rotating current session after password change:** Both `SetPassword` and `ChangePassword` increment `session_version`, immediately invalidating all other devices. Call `a.LoginSession(r.Context(), user.ID)` right after if you want the current browser to stay signed in with a freshly rotated cookie.

Retrieve raw, idempotent PostgreSQL DDL (no hardcoded `public.` prefix) for `goose`, `golang-migrate`, or `Atlas`:

```go
ddl := auth.MigrationSQL()
```

Unit-test your protected handlers without a database using `auth.ContextWithUser`:

```go
req := httptest.NewRequest(http.MethodGet, "/api/approval", nil)
req = req.WithContext(auth.ContextWithUser(req.Context(), &auth.User{
	ID:    "test-user-id",
	Email: "manager@example.com",
	Role:  "manager",
}))
rec := httptest.NewRecorder()
a.RequireMinRole("manager")(approvalHandler).ServeHTTP(rec, req)
```

---

## Security Model & Production Checklist

Before deploying to the public internet:

1. **Enforce HTTP rate limiting at your reverse proxy or edge** (Nginx, Cloudflare, Traefik) on `POST /auth/login` and `POST /auth/register`. `go-auth` caps parallel Argon2id executions to prevent OOM crashes, but does not replace per-IP/account brute-force rate limiting.
2. **Terminate TLS/HTTPS** and keep `AUTH_COOKIE_SECURE=true` (the default).
3. **Mount server-to-server webhooks outside `a.Middleware`** (e.g. Stripe/payment webhooks) so `http.CrossOriginProtection` does not reject them.
4. **Skip `a.Middleware` on static assets and `/healthz`** to avoid unnecessary session reads/writes. At high traffic (>100 req/s authenticated), swap `pgxstore` for Redis via `WithSessionStore`.
5. **Configure `http.Server` timeouts** (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`) as shown in [cmd/demo/main.go](cmd/demo/main.go).
6. **Never expose self-service role switching** (`DEMO_ALLOW_ROLE_SWITCH` exists exclusively inside `cmd/demo`).

---

## Troubleshooting & Common Pitfalls

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Cookie never saved on `http://localhost` | `CookieSecure` defaults to `true` (HTTPS-only) | Set `AUTH_COOKIE_SECURE=false` or `auth.WithCookieSecure(false)` locally only. |
| Google callback always redirects to `ErrorRedirect` | `SameSite=Strict` strips cookie on callback, or email already exists as unverified local account | Keep `SameSite=Lax` (default); check server logs for `ErrAccountLinkBlocked` or `ErrOAuthStateMismatch`. |
| `403 cross-origin request rejected` on SPA or webhook | Missing frontend origin in `WithTrustedOrigins`, or webhook wrapped in `a.Middleware` | Add SPA origin via `WithTrustedOrigins("https://web.example.com")`; mount external webhooks outside `a.Middleware`. |
| `sessions` table schema conflict in existing DB | `alexedwards/scs/pgxstore` uses table name `sessions` | Isolate via PostgreSQL `search_path` in your `pgxpool` DSN or supply a custom `WithSessionStore`. |
| User gets `401` right after changing password | `ChangePassword` / `SetPassword` increments `session_version` | Call `a.LoginSession(r.Context(), user.ID)` in the password-change handler to keep the current device signed in. |
| `RequireMinRole` always returns `403` | `WithRoleHierarchy(...)` was not passed to `New` | Configure `auth.WithRoleHierarchy(...)` with ordered roles from lowest to highest. |

---

## Running Tests

Unit tests (no database required):

```bash
go test -race -v ./...
```

Full suite including PostgreSQL integration tests:

```bash
docker compose up -d
DATABASE_URL=postgres://auth:auth@localhost:5432/auth_go?sslmode=disable go test -race -v ./...
```

---

## Additional Documentation

- [LLM Agent Quick Reference](llms.txt) & [Portable Agent Skill](skills/go-auth/SKILL.md)
- [Contributor Agent Guide](AGENTS.md)
- [Usage & Fine-Tuning Guide](docs/USAGE.md)
- [HTTP API Contracts](docs/api/contracts/auth.md) & [API Standardization](docs/api/STANDARDIZATION.md)
- [Database ERD](docs/database/ERD.md) & [State Management Map](docs/STATE_MANAGEMENT_MAP.md)
- [Architecture Decision Log (ADR)](docs/DECISION_LOG.md)
- [Known Issues & Operational Notes](docs/KNOWN_ISSUES.md)
- [Changelog](CHANGELOG.md)

---

## License

MIT License — see [LICENSE](LICENSE).
