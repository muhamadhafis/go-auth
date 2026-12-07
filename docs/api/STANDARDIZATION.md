# API Standardization

## Content Type & Body Limit

- Seluruh endpoint JSON menerima dan mengembalikan `Content-Type: application/json; charset=utf-8`.
- Ukuran payload body JSON dibatasi maksimum 64 KB melalui `http.MaxBytesReader`.

## Standard Error Format

Format default (dapat ditimpa melalui `auth.WithErrorHandler`):

```json
{
  "error": "invalid credentials"
}
```

Pemetaan status HTTP default:
- `400 Bad Request`: `ErrInvalidInput`, payload JSON tidak valid, atau payload melebihi batas.
- `401 Unauthorized`: `ErrInvalidCredentials`, `ErrUnauthenticated`.
- `403 Forbidden`: `ErrEmailNotVerified`, pelanggaran `http.CrossOriginProtection`.
- `404 Not Found`: `ErrGoogleDisabled`, `ErrUserNotFound`.
- `409 Conflict`: `ErrEmailTaken`, `ErrUsernameTaken`.
- `500 Internal Server Error`: kegagalan internal database atau session store.

## CSRF Protection

Seluruh request mutasi (`POST`, `PUT`, `PATCH`, `DELETE`) pada `Handler()` dilindungi `net/http.NewCrossOriginProtection()` yang memeriksa header `Sec-Fetch-Site` dan `Origin`.
