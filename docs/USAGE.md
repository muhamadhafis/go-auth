# Usage & Fine-Tuning Guide

## 1. Setup Default (Username/Email + Password)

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

Kode di atas mengaktifkan autentikasi lokal tanpa konfigurasi tambahan dan memproteksi `/api/profile` dengan session cookie PostgreSQL.

## 2. Mengaktifkan Google Login

Melalui kode:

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

Atau otomatis dari environment variable (`AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENT_SECRET`, `AUTH_GOOGLE_REDIRECT_URL`):

```go
a, err := auth.NewFromEnv(pool)
```

## 3. Fine-Tuning Hooks, Headless API, dan Testing

- **Lifecycle Hooks:** Pasang `auth.WithOnRegister`, `auth.WithOnLogin`, atau `auth.WithOnLogout` untuk membuat profil aplikasi atau audit log. Pada login Google pertama kali, `ev.Profile` berisi `Name` dan `AvatarURL`.
- **Akun Google-First:** Panggil `a.SetUsername(ctx, userID, username)` dan `a.SetPassword(ctx, userID, newPassword)` dari handler pengaturan akun aplikasi Anda.
- **Headless Mode:** Panggil `a.Register`, `a.Authenticate`, `a.LoginSession`, dan `a.LogoutSession` langsung dari handler HTMX, Templ, Gin, atau Echo.
- **Unit Testing Handler Konsumen:** Gunakan `auth.ContextWithUser(req.Context(), &auth.User{ID: "test-id", Email: "dev@example.com"})` tanpa memerlukan database.
- **Migration Tool Eksternal:** Ambil DDL mentah melalui `auth.MigrationSQL()`.
