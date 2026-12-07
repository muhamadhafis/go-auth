# Usage & Fine-Tuning Guide

## 1. Default Setup (Username/Email + Password)

```go
pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
if err != nil {
	log.Fatal(err)
}
defer pool.Close()

a, err := auth.New(pool)
if err != nil {
	log.Fatal(err)
}
defer a.Close()

if err := a.Migrate(ctx); err != nil {
	log.Fatal(err)
}

mux := http.NewServeMux()
mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
mux.Handle("/api/profile", a.RequireAuth(profileHandler))

log.Fatal(http.ListenAndServe(":8080", a.Middleware(mux)))
```

This enables local authentication (12-character minimum password), automatic CSRF protection across all routes wrapped by `a.Middleware(mux)`, and PostgreSQL server-side cookie sessions.

> **External webhooks:** Mount server-to-server webhook endpoints (e.g. Stripe/payment callbacks) outside `a.Middleware` so browser CSRF checks do not reject them.
> **Production rate limiting:** Enforce per-IP/account rate limits on `/auth/login` and `/auth/register` at your reverse proxy (Nginx, Cloudflare, Traefik) or HTTP middleware layer.

## 2. Password Policy (`PasswordPolicy`)

By default passwords must be **12–128 characters**. Enable uppercase, digit, and symbol requirements via code or environment variables:

```go
a, err := auth.New(
	pool,
	auth.WithPasswordPolicy(auth.PasswordPolicy{
		MinLength:        12,
		RequireUppercase: true,
		RequireDigit:     true,
		RequireSymbol:    true,
	}),
)
```

Or via `auth.NewFromEnv(pool)` with `AUTH_PASSWORD_MIN_LENGTH`, `AUTH_PASSWORD_REQUIRE_UPPER`, `AUTH_PASSWORD_REQUIRE_DIGIT`, and `AUTH_PASSWORD_REQUIRE_SYMBOL`.

## 3. Roles & Hierarchical RBAC

Every user has a `Role`. Public registration (`POST /auth/register` and Google OAuth) **always** assigns the server-configured default role and rejects any client-supplied `role` field.

```go
a, err := auth.New(
	pool,
	auth.WithRoleHierarchy("staff", "supervisor", "manager", "director", "admin"),
)

// Exact role match:
mux.Handle("GET /api/audit", a.RequireRoles("supervisor", "director")(auditHandler))

// Hierarchical minimum role (allows manager, director, and admin):
mux.Handle("GET /api/approval", a.RequireMinRole("manager")(approvalHandler))
```

Update a user's role from an authorized admin handler:

```go
updated, err := a.SetRole(ctx, userID, "manager")
```

## 4. Enabling Google Login

Via code:

```go
a, err := auth.New(
	pool,
	auth.WithGoogle(auth.GoogleConfig{
		ClientID:     os.Getenv("AUTH_GOOGLE_CLIENT_ID"),
		ClientSecret: os.Getenv("AUTH_GOOGLE_CLIENT_SECRET"),
		RedirectURL:  "http://localhost:8080/auth/google/callback",
	}),
)
```

Or automatically via environment variables (`AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENT_SECRET`, `AUTH_GOOGLE_REDIRECT_URL`):

```go
a, err := auth.NewFromEnv(pool)
```

## 5. Hooks, Headless API & Testing

- **Lifecycle Hooks:** Attach `auth.WithOnRegister`, `auth.WithOnLogin`, or `auth.WithOnLogout` to provision application profiles or emit audit logs. On first Google login, `ev.Profile` includes `Name` and `AvatarURL`.
- **Session Rotation on Password Change:** `SetPassword` and `ChangePassword` increment `session_version`, immediately invalidating sessions on all other devices. Call `a.LoginSession(r.Context(), user.ID)` in your HTTP handler if you want the current browser to stay signed in with a rotated token.
- **Headless Mode:** Call `a.Register`, `a.Authenticate`, `a.SetRole`, `a.LoginSession`, and `a.LogoutSession` directly from HTMX, Templ, Gin, Chi, or Echo handlers.
- **Unit Testing Consumer Handlers:** Inject mock users via `auth.ContextWithUser(req.Context(), &auth.User{ID: "test-id", Email: "dev@example.com", Role: "manager"})` without a database.
- **External Migration Tools:** Retrieve raw idempotent SQL via `auth.MigrationSQL()`.
