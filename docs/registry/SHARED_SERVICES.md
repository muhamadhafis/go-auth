# Shared Services & Extension Points

## Internal Components (`package auth`)

- **Argon2id Hasher & Policy (`password.go`):** PHC encode/decode, constant-time verification, and configurable `PasswordPolicy`.
- **PostgreSQL Repository (`store.go`):** `userRepository` implementation over `*pgxpool.Pool` with embedded idempotent SQL migration.
- **Google OAuth2 Provider (`oauth_google.go`):** Authorization Code + PKCE (`S256`) and Google OIDC UserInfo verification.

## Public Extension Points

- `WithGoogle(GoogleConfig)` — enables Google OAuth2 login.
- `WithOnRegister`, `WithOnLogin`, `WithOnLogout` — lifecycle hooks carrying `AuthEvent` and `OAuthProfile`.
- `WithErrorHandler(ErrorHandlerFunc)` — customizes HTTP error responses across all handlers and middleware.
- `WithArgon2Params(Argon2Params)`, `WithPasswordPolicy(PasswordPolicy)`, & `WithPasswordValidator(func(string) error)` — password hashing and strength policies.
- `WithDefaultRole(string)` & `WithRoleHierarchy(...string)` — default role and tiered RBAC ordering for `SetRole`, `RequireRoles`, and `RequireMinRole`.
- `WithSessionStore(scs.Store)` & `SessionManager()` — swap session backend (e.g. Redis) or tune SCS cookie settings.
- `WithLogger(*slog.Logger)` — structured logging integration.
- `ContextWithUser(ctx, u)` — inject mock users in consumer unit tests.
- `MigrationSQL()` — retrieve raw SQL DDL for external migration tools.
