# Auth API Contracts

All paths below are relative to the consumer mount prefix (for example `/auth`).

## `POST /register`

Creates a new local account with the default role and immediately starts an authenticated session (`RenewToken` + `Clear`). Unknown fields (including `role`) are rejected with `400 Bad Request`.

Request:

```json
{
  "username": "alice",
  "email": "alice@example.com",
  "password": "secretpassword123"
}
```

`username` is optional (may be empty or omitted). Default password policy requires 12–128 characters.

Response `201 Created`:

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

## `POST /login`

Authenticates a user by case-insensitive `email` or `username` and `password`.

Request:

```json
{
  "identifier": "alice",
  "password": "secretpassword123"
}
```

Response `200 OK`: `{"user": {...}}` with a freshly rotated session cookie.

## `POST /logout`

Destroys the active server-side session (`Destroy`) and triggers `OnLogout` if the session held a `user_id`.

Response `200 OK`:

```json
{
  "ok": true
}
```

## `GET /me`

Returns the active authenticated user profile, or `401 Unauthorized` when unauthenticated or revoked.

Response `200 OK`: `{"user": {...}}`.

## `GET /providers`

Reports enabled authentication providers for UI discovery.

Response `200 OK`:

```json
{
  "password": true,
  "google": false
}
```

## `GET /google/login`

- If Google Login is disabled: `404 Not Found`.
- If enabled: stores `state`, PKCE `code_verifier`, and 10-minute expiration in the session, then redirects (`302 Found`) to Google's authorization endpoint.

## `GET /google/callback`

- If Google Login is disabled: `404 Not Found`.
- If enabled: validates one-time `state` and expiration, exchanges `code` + PKCE verifier, enforces `email_verified == true`, blocks linking onto unverified local accounts, rotates and clears the session, fires `OnRegister` (on new signup) and `OnLogin`, then redirects (`302 Found`) to `SuccessRedirect` (or `ErrorRedirect` on failure).
