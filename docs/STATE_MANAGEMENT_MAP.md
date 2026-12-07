# State Management Map

## Server-Side Session State (`sessions` table via SCS)

| Session Key | Type | Lifecycle | Purpose |
| :--- | :--- | :--- | :--- |
| `auth_user_id` | `string` (UUID) | Set on login/register after `RenewToken` + `Clear`; removed by `Destroy` on logout | Authenticated user identity |
| `auth_session_version` | `int` | Set on login/register; compared to `auth_users.session_version` on every request | Instant revocation of all prior sessions on password change |
| `auth_oauth_state` | `string` | Set on `GET /google/login`; popped once on `GET /google/callback` | OAuth2 anti-CSRF state token |
| `auth_oauth_verifier` | `string` | Set on `GET /google/login`; popped once on `GET /google/callback` | Server-side PKCE `code_verifier` |
| `auth_oauth_exp` | `string` (Unix) | Set on `GET /google/login` (+10m); validated and popped on callback | OAuth2 state expiration timestamp |

## Request Context State (`context.Context`)

- `UserFromContext(ctx)` reads the `*auth.User` hydrated by `Middleware` from the active session.
- `ContextWithUser(ctx, u)` injects a `*auth.User` directly for database-free consumer handler unit tests.
