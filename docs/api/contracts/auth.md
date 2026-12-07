# Auth API Contracts

Seluruh path di bawah relatif terhadap mount prefix consumer (misalnya `/auth`).

## `POST /register`

Membuat akun lokal baru dan langsung membuat sesi terautentikasi (`RenewToken`).

Request:

```json
{
  "username": "alice",
  "email": "alice@example.com",
  "password": "secretpassword123"
}
```

Field `username` bersifat opsional (boleh kosong atau dihilangkan).

Response `201 Created`:

```json
{
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "username": "alice",
    "email": "alice@example.com",
    "has_password": true,
    "created_at": "2026-12-07T10:00:00Z",
    "updated_at": "2026-12-07T10:00:00Z"
  }
}
```

## `POST /login`

Mengautentikasi user menggunakan `email` atau `username` (case-insensitive) dan `password`.

Request:

```json
{
  "identifier": "alice",
  "password": "secretpassword123"
}
```

Response `200 OK`: payload `{"user": {...}}` disertai Set-Cookie sesi baru.

## `POST /logout`

Menghapus sesi aktif dari PostgreSQL (`Destroy`) dan memicu hook `OnLogout` jika sesi memiliki `user_id`.

Response `200 OK`:

```json
{
  "ok": true
}
```

## `GET /me`

Mengembalikan profil user dari sesi aktif, atau `401 Unauthorized` jika belum login.

Response `200 OK`: payload `{"user": {...}}`.

## `GET /providers`

Mengembalikan status provider autentikasi aktif untuk kebutuhan UI.

Response `200 OK`:

```json
{
  "password": true,
  "google": false
}
```

## `GET /google/login`

- Jika Google Login nonaktif: `404 Not Found`.
- Jika aktif: menyimpan `state` dan PKCE `code_verifier` di sesi server lalu `302 Found` ke halaman otorisasi Google.

## `GET /google/callback`

- Jika Google Login nonaktif: `404 Not Found`.
- Jika aktif: memvalidasi `state`, menukar `code` + PKCE verifier, memverifikasi `email_verified == true`, menautkan/membuat user, memanggil `RenewToken`, memicu `OnRegister` (jika baru) dan `OnLogin`, lalu `302 Found` ke `SuccessRedirect` (atau `ErrorRedirect` saat gagal).
