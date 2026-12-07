# Known Issues & Operational Notes

1. **Fixed `sessions` Table Name in `pgxstore`:**
   `alexedwards/scs/pgxstore` reads and writes a table named `sessions`. If your project already has a `sessions` table with a different schema, isolate `go-auth` via PostgreSQL `search_path` on `pgxpool` or supply a custom store with `WithSessionStore`.
2. **`Secure` Cookies on HTTP Localhost:**
   `CookieSecure` defaults to `true`. For local HTTP development without TLS, set `AUTH_COOKIE_SECURE=false` or `auth.WithCookieSecure(false)`.
3. **Cross-Domain Frontend (Separate SPA Origin):**
   When serving a frontend on a different domain from the Go API, register the frontend origin via `WithTrustedOrigins(...)` (or `AUTH_TRUSTED_ORIGINS`), attach CORS middleware with `Access-Control-Allow-Credentials: true`, and set `a.SessionManager().Cookie.SameSite = http.SameSiteNoneMode` over HTTPS.
4. **Do Not Use `SameSite=Strict` with Google Login:**
   Setting `a.SessionManager().Cookie.SameSite = http.SameSiteStrictMode` prevents browsers from sending the session cookie on the redirect back to `/google/callback`, causing OAuth `state` validation to fail.
5. **Transaction Boundary for `OnRegister` Hook:**
   `OnRegister` executes after the `auth_users` row commits so external calls do not hold database locks. If the hook returns an error, the user row remains committed; consumer profile provisioning should be idempotent.
6. **External Webhooks & `Middleware` CSRF:**
   Because `a.Middleware` enforces `http.CrossOriginProtection` on unsafe HTTP methods, mount server-to-server webhook endpoints outside `a.Middleware`.
