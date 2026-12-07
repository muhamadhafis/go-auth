# Product Requirements Document — go-auth

## Objective

Provide an embeddable, PostgreSQL-backed Go authentication and role-based access control library with minimal configuration for reuse across projects, supporting local `username`/`email` + `password` authentication by default and optional Google Login.

## Functional Requirements

1. **Zero-Config Local Auth:** Registration and login via case-insensitive `email` or `username` with Argon2id password hashing (PHC format + concurrency semaphore), configurable password policy (default 12–128 characters with optional uppercase, digit, and symbol toggles), and PostgreSQL server-side cookie sessions (`alexedwards/scs/v2` + `pgxstore`) with `session_version` revocation.
2. **Optional Google Login:** Disabled by default; enabled via `auth.WithGoogle(...)` or environment variables (`auth.NewFromEnv`). Uses Authorization Code + PKCE (`S256`), constant-time `state` validation, `email_verified == true` verification, and Pre-Account Takeover protection (never auto-links onto unverified local accounts).
3. **Account Model & Role Hierarchy (RBAC):** Optional (nullable) `username` on both local and Google-first accounts; Google-first users have `HasPassword: false` and `EmailVerified: true`. Every user carries a `role` column (default `"user"` or the lowest tier in `WithRoleHierarchy(...)`) with `RequireRoles`, `RequireMinRole`, and headless APIs (`SetRole`, `SetUsername`, `SetPassword`, `ChangePassword`).
4. **Embeddable & Fine-Tunable:** Exposes `http.Handler`, `Middleware` (including `http.CrossOriginProtection` and `session_version` enforcement), `RequireAuth`, `RequireRoles`, `RequireMinRole`, `UserFromContext`, `ContextWithUser`, headless service methods, lifecycle hooks (`OnRegister`, `OnLogin`, `OnLogout`), `WithPasswordPolicy`, `WithPasswordValidator`, `WithDefaultRole`, `WithRoleHierarchy`, `WithErrorHandler`, `WithLogger`, `WithArgon2Params`, `WithSessionStore`, `SessionManager`, and `MigrationSQL`.
5. **Testing UI:** Isolated binary in `cmd/demo` serving an embedded, zero-dependency HTML workbench for testing local auth, Google OAuth2, password policies, role hierarchy gates, and account management.

## Non-Goals (v1)

- SMTP-based email verification flows.
- Self-service forgot/reset password flows.
- MFA/TOTP.
- Multi-tenancy and fine-grained permission matrices.
- JWT access/refresh tokens.
- Built-in distributed HTTP rate limiting.
