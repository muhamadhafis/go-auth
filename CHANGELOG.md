# Changelog

## [Unreleased]

### Added
- Core reusable Go authentication package (`github.com/muhamadhafis/go-auth`) with Argon2id (+ anti-OOM concurrency semaphore), `alexedwards/scs/v2`, `pgxstore`, and embedded idempotent PostgreSQL migration.
- Security hardening: Pre-Account Takeover guard (`email_verified`), automatic CSRF protection (`http.CrossOriginProtection`) in `Middleware`, session `Clear` + `RenewToken` on login, instant cross-device session revocation via `session_version` on password changes, per-instance `dummyPasswordHash`, `Cache-Control: no-store` & `X-Content-Type-Options: nosniff` auth headers, and OAuth transaction conflict retry.
- Configurable password policy (`PasswordPolicy`): default 12-character minimum with optional uppercase, digit, and symbol toggles via `WithPasswordPolicy` or `AUTH_PASSWORD_*` environment variables.
- Role-based access control & hierarchical leveling (`role`, `WithDefaultRole`, `WithRoleHierarchy`, `SetRole`, `RequireRoles`, `RequireMinRole`, `ErrForbidden`).
- Optional Google OAuth2 + PKCE login enabled via options or environment variables.
- Headless service API, lifecycle hooks (`OnRegister`, `OnLogin`, `OnLogout`), and `ContextWithUser` test helper.
- Adaptive light/dark testing console in `cmd/demo` with interactive role simulation (`DEMO_ALLOW_ROLE_SWITCH`).
- Unit tests, PostgreSQL integration tests, GoDoc comments, and GitHub Actions CI.
