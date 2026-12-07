# Decision Log (ADR)

## ADR-001: Server-Side Cookie Sessions (`alexedwards/scs/v2`) vs JWT

- **Decision:** Use `alexedwards/scs/v2` + `pgxstore` in v1.
- **Rationale:** Instant server-side revocation on logout or password change, no tokens stored in browser `localStorage`, and no refresh-token rotation complexity.

## ADR-002: `*pgxpool.Pool` Connection Contract

- **Decision:** Constructors accept `*pgxpool.Pool` from `github.com/jackc/pgx/v5/pgxpool`.
- **Rationale:** Matches Go's de facto PostgreSQL driver and integrates directly with `alexedwards/scs/pgxstore` without adapter wrappers.

## ADR-003: Argon2id Default Parameters, PHC Format & Concurrency Guard

- **Decision:** Default `memory = 19456` (19 MiB), `iterations = 2`, `parallelism = 1`, `saltLength = 16`, `keyLength = 32` stored in PHC format (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`), guarded by a per-instance semaphore sized to `GOMAXPROCS` and a per-instance `dummyPasswordHash`.
- **Rationale:** Meets OWASP minimum recommendations while keeping memory safe on small containers, prevents timing leaks when custom `WithArgon2Params` are configured, and preserves compatibility with existing hashes when parameters are upgraded.

## ADR-004: Nullable `username` & Disallowing `@`

- **Decision:** `username` is nullable (supporting Google-first and email-only signups) with a partial unique index `LOWER(username) WHERE username IS NOT NULL`, constrained to `^[a-zA-Z0-9_.-]{3,32}$`.
- **Rationale:** Eliminates namespace collisions between `username` and `email` in the single login `identifier` field.

## ADR-005: `SameSite=Lax` & `net/http.CrossOriginProtection` in `Middleware`

- **Decision:** Session cookies default to `HttpOnly: true`, `SameSite: http.SameSiteLaxMode`, `Secure: true`. `net/http.NewCrossOriginProtection()` runs inside `Middleware` (as well as standalone `Handler()` without double-checking), and `/auth/*` responses set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- **Rationale:** `SameSite=Strict` strips cookies on the top-level Google OAuth2 callback redirect, while placing `CrossOriginProtection` inside `Middleware` protects all consumer mutation routes under the same `WithTrustedOrigins` allowlist.

## ADR-006: Pre-Account Takeover Protection for Google OAuth2

- **Decision:** Verified Google accounts (`email_verified == true`) only auto-link to an existing local account if `auth_users.email_verified = TRUE`; unverified local accounts reject auto-linking with `ErrAccountLinkBlocked`. Conversely, `POST /register` with an existing Google-only email fails with `ErrEmailTaken`.
- **Rationale:** Blocks two-way account hijacking: attackers cannot pre-register a victim's unverified email to silently hijack a later Google login, nor hijack an existing Google-only account via local registration.

## ADR-007: Role & Hierarchical Leveling (Single Column + Config Hierarchy)

- **Decision:** Store a single `role TEXT NOT NULL DEFAULT 'user'` column on `auth_users` and express optional hierarchy order in code via `WithRoleHierarchy(...)` for `RequireMinRole` and `RequireRoles`.
- **Rationale:** Role names and tier counts vary across applications (`staff < supervisor < manager < director < admin`, etc.). Keeping ordering in configuration avoids database rank drift whenever new tiers are inserted.
