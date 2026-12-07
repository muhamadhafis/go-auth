# API Standardization

## Content Type & Body Limit

- All JSON endpoints accept and return `Content-Type: application/json; charset=utf-8`.
- Request JSON bodies are capped at 64 KiB via `http.MaxBytesReader`, disallow unknown fields, and accept only a single JSON object.

## Standard Error Format

Default error response format (overridable via `auth.WithErrorHandler`):

```json
{
  "error": "invalid credentials"
}
```

Default HTTP status mapping:
- `400 Bad Request`: `ErrInvalidInput`, invalid JSON payload, unknown JSON fields, or body limit exceeded.
- `401 Unauthorized`: `ErrInvalidCredentials`, `ErrUnauthenticated`.
- `403 Forbidden`: `ErrForbidden`, `http.CrossOriginProtection` denial.
- `404 Not Found`: `ErrGoogleDisabled`, `ErrUserNotFound`.
- `409 Conflict`: `ErrEmailTaken`, `ErrUsernameTaken`, `ErrAccountLinkBlocked`.
- `500 Internal Server Error`: internal database or session store failure.

## CSRF Protection & Security Headers

- All unsafe requests (`POST`, `PUT`, `PATCH`, `DELETE`) handled by `Middleware` or `Handler()` are guarded by `net/http.NewCrossOriginProtection()` (`Sec-Fetch-Site` and `Origin` verification).
- All `Handler()` (`/auth/*`) responses include `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
