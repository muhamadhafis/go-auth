---
name: go-auth
description: >
  Integrate, configure, and troubleshoot github.com/muhamadhafis/go-auth (PostgreSQL-backed Go
  authentication, server-side cookie sessions, Argon2id, Google OAuth2 + PKCE, password policies,
  and hierarchical RBAC) in Go services using net/http, Chi, Gin, Echo, or HTMX.
---

# go-auth Integration Guide

Use this skill whenever the user asks to add, configure, extend, or debug authentication or RBAC with `github.com/muhamadhafis/go-auth` (`package auth`).

## 1. Read the Exact Spec First

Before writing code, read `llms.txt` from the `go-auth` repository (or run `go doc github.com/muhamadhafis/go-auth`) to verify exact signatures, option names, and sentinel errors. Never invent option names or middleware methods.

## 2. Standard Integration Workflow

1. **Check prerequisites:** Confirm the target project uses **Go 1.26+** and **PostgreSQL 13+** with `github.com/jackc/pgx/v5/pgxpool`.
2. **Install:** Run `go get github.com/muhamadhafis/go-auth`.
3. **Initialize `Auth`:**
   - Prefer `auth.NewFromEnv(pool, opts...)` for apps configured by `AUTH_*` environment variables, or `auth.New(pool, opts...)` for explicit Go configuration.
   - Always `defer a.Close()` right after initialization.
   - Run `a.Migrate(ctx)` on startup, or export raw DDL via `auth.MigrationSQL()` when the project uses an external migration tool (`goose`, `golang-migrate`, `Atlas`).
4. **Configure Password Policy & RBAC (when requested):**
   - Default password policy is 12–128 characters. Toggle uppercase/digit/symbol via `auth.WithPasswordPolicy(...)` or `AUTH_PASSWORD_*` env vars.
   - For tiered roles, pass `auth.WithRoleHierarchy("lowest", ..., "highest")`. The lowest role becomes the default signup role unless `auth.WithDefaultRole(...)` is also set.
   - Protect routes with `a.RequireAuth`, `a.RequireRoles(...)` (exact match), or `a.RequireMinRole(...)` (hierarchical minimum).
   - Expose role updates ONLY behind admin-authorized handlers calling `a.SetRole(ctx, targetID, role)`.
5. **Mount HTTP Handlers & Middleware Correctly:**
   - Mount auth routes: `mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))`.
   - Wrap the **outer** router with `a.Middleware(router)`:
     - `net/http`: `http.ListenAndServe(addr, a.Middleware(mux))`
     - **Chi**: `r.Use(a.Middleware)`
     - **Gin / Echo**: wrap the entire `*gin.Engine` / `*echo.Echo` in `&http.Server{Handler: a.Middleware(router)}` and read `auth.UserFromContext(c.Request.Context())` inside handlers.
   - Mount server-to-server webhooks (e.g. Stripe) **outside** `a.Middleware` so browser CSRF protection does not reject them.
6. **Password Changes in HTTP Handlers:**
   - `a.ChangePassword` and `a.SetPassword` increment `session_version`, revoking all other devices immediately.
   - Call `a.LoginSession(r.Context(), user.ID)` right after a successful password update if the current browser should stay signed in.
7. **Write Database-Free Unit Tests:**
   - Use `auth.ContextWithUser(req.Context(), &auth.User{ID: "...", Email: "...", Role: "..."})` to test protected and role-gated handlers without spinning up PostgreSQL.

## 3. Non-Negotiable Security Guardrails

- **NEVER** wrap `a.Middleware` inside a per-route Gin/Echo middleware that exits before `c.Next()` — `scs/v2` commits session cookies when the wrapped `http.Handler` returns.
- **NEVER** set `a.SessionManager().Cookie.SameSite = http.SameSiteStrictMode` when Google Login is enabled (breaks `/google/callback` state validation).
- **NEVER** disable `CookieSecure` in production (`WithCookieSecure(false)` is strictly for HTTP localhost).
- **NEVER** copy `cmd/demo`'s `DEMO_ALLOW_ROLE_SWITCH` endpoint into production code.
- **ALWAYS** remind the user to enforce per-IP/account HTTP rate limiting on `/auth/login` and `/auth/register` at their reverse proxy (Nginx, Cloudflare, Traefik) or edge middleware.
