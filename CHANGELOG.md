# Changelog

## [Unreleased]

### Added
- Core reusable Go authentication package (`auth-go`) dengan Argon2id, `alexedwards/scs/v2`, `pgxstore`, dan embedded PostgreSQL migration.
- Optional Google OAuth2 + PKCE login yang aktif lewat option atau environment variable.
- Headless service API, lifecycle hooks (`OnRegister`, `OnLogin`, `OnLogout`), dan helper unit test `ContextWithUser`.
- Demo server dan embedded HTML testing UI pada `cmd/demo`.
- Unit tests dan PostgreSQL integration tests.
