// Package auth provides an embeddable, PostgreSQL-backed authentication and RBAC library for Go.
//
// It combines Argon2id password hashing, server-side cookie sessions (alexedwards/scs/v2),
// net/http CrossOriginProtection, optional Google OAuth2 + PKCE sign-in, configurable password
// policies, and role-based access control.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/alexedwards/scs/pgxstore"
	"github.com/alexedwards/scs/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2"
)

const (
	sessionKeyUserID        = "auth_user_id"
	sessionKeyVersion       = "auth_session_version"
	sessionKeyOAuthState    = "auth_oauth_state"
	sessionKeyOAuthVerifier = "auth_oauth_verifier"
	sessionKeyOAuthExp      = "auth_oauth_exp"
	maxAuthPasswordBytes    = 1024
)

var (
	usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`)
	rolePattern     = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
)

// User represents the public profile of an authenticated account.
type User struct {
	ID            string    `json:"id"`
	Username      *string   `json:"username,omitempty"`
	Email         string    `json:"email"`
	EmailVerified bool      `json:"email_verified"`
	Role          string    `json:"role"`
	HasPassword   bool      `json:"has_password"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// RegisterInput contains the fields accepted when registering a local password account.
type RegisterInput struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

// Auth manages user authentication, sessions, optional Google OAuth2, and role authorization.
type Auth struct {
	cfg               config
	repo              userRepository
	session           *scs.SessionManager
	pgSessionStore    *pgxstore.PostgresStore
	oauthGoogle       *oauth2.Config
	csrf              *http.CrossOriginProtection
	logger            *slog.Logger
	dummyPasswordHash string
	argon2Sem         chan struct{}
	roleRanks         map[string]int
}

// New constructs an Auth instance backed by pool with optional configuration.
func New(pool *pgxpool.Pool, opts ...Option) (*Auth, error) {
	cfg := defaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if err := cfg.argon2Params.validate(); err != nil {
		return nil, err
	}

	if cfg.passwordValidator == nil {
		pol, err := cfg.passwordPolicy.normalized()
		if err != nil {
			return nil, err
		}
		cfg.passwordPolicy = pol
		cfg.passwordValidator = pol.Validate
	}

	var roleRanks map[string]int
	if len(cfg.roleHierarchy) > 0 {
		roleRanks = make(map[string]int, len(cfg.roleHierarchy))
		normalizedHierarchy := make([]string, 0, len(cfg.roleHierarchy))
		for i, raw := range cfg.roleHierarchy {
			r, err := normalizeRole(raw)
			if err != nil {
				return nil, fmt.Errorf("auth: invalid role in hierarchy: %w", err)
			}
			if _, exists := roleRanks[r]; exists {
				return nil, fmt.Errorf("auth: duplicate role %q in hierarchy", r)
			}
			roleRanks[r] = i
			normalizedHierarchy = append(normalizedHierarchy, r)
		}
		cfg.roleHierarchy = normalizedHierarchy
		if !cfg.defaultRoleSet {
			cfg.defaultRole = normalizedHierarchy[0]
		}
	}

	defaultRole, err := normalizeRole(cfg.defaultRole)
	if err != nil {
		return nil, fmt.Errorf("auth: invalid default role: %w", err)
	}
	if len(roleRanks) > 0 {
		if _, ok := roleRanks[defaultRole]; !ok {
			return nil, fmt.Errorf("auth: default role %q is not present in role hierarchy", defaultRole)
		}
	}
	cfg.defaultRole = defaultRole

	dummyHash, err := HashPassword("auth-go-dummy-password", cfg.argon2Params)
	if err != nil {
		return nil, err
	}

	repo := cfg.repo
	if repo == nil {
		if pool == nil {
			return nil, errors.New("auth: pgxpool.Pool is required")
		}
		repo = newPGStore(pool)
	}

	var oauthGoogle *oauth2.Config
	if cfg.google != nil {
		if cfg.google.ClientID == "" || cfg.google.ClientSecret == "" || cfg.google.RedirectURL == "" {
			return nil, errors.New("auth: google config requires client id, client secret, and redirect url")
		}
		oauthGoogle = &oauth2.Config{
			ClientID:     cfg.google.ClientID,
			ClientSecret: cfg.google.ClientSecret,
			RedirectURL:  cfg.google.RedirectURL,
			Scopes:       []string{"openid", "email", "profile"},
			Endpoint:     cfg.googleEndpoint,
		}
	}

	csrf := http.NewCrossOriginProtection()
	for _, origin := range cfg.trustedOrigins {
		if err := csrf.AddTrustedOrigin(origin); err != nil {
			return nil, fmt.Errorf("auth: invalid trusted origin %q: %w", origin, err)
		}
	}
	csrf.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request rejected"})
	}))

	sm := scs.New()
	sm.Lifetime = cfg.sessionLifetime
	sm.IdleTimeout = cfg.idleTimeout
	sm.Cookie.Name = cfg.cookieName
	sm.Cookie.HttpOnly = true
	sm.Cookie.Persist = true
	sm.Cookie.SameSite = http.SameSiteLaxMode
	sm.Cookie.Secure = cfg.cookieSecure

	var pgSessionStore *pgxstore.PostgresStore
	if cfg.sessionStore != nil {
		sm.Store = cfg.sessionStore
	} else {
		if pool == nil {
			return nil, errors.New("auth: pgxpool.Pool or custom session store is required")
		}
		pgSessionStore = pgxstore.New(pool)
		sm.Store = pgSessionStore
	}

	semCap := max(runtime.GOMAXPROCS(0), 1)
	a := &Auth{
		cfg:               cfg,
		repo:              repo,
		session:           sm,
		pgSessionStore:    pgSessionStore,
		oauthGoogle:       oauthGoogle,
		csrf:              csrf,
		logger:            cfg.logger,
		dummyPasswordHash: dummyHash,
		argon2Sem:         make(chan struct{}, semCap),
		roleRanks:         roleRanks,
	}

	sm.ErrorFunc = func(w http.ResponseWriter, r *http.Request, err error) {
		a.logger.Error("session error", "err", err)
		a.handleError(w, r, err)
	}

	return a, nil
}

// NewFromEnv reads AUTH_* environment variables and passes them before opts to New.
func NewFromEnv(pool *pgxpool.Pool, opts ...Option) (*Auth, error) {
	var envOpts []Option

	if raw := strings.TrimSpace(os.Getenv("AUTH_COOKIE_SECURE")); raw != "" {
		secure, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("auth: invalid AUTH_COOKIE_SECURE %q: %w", raw, err)
		}
		envOpts = append(envOpts, WithCookieSecure(secure))
	}

	if raw := strings.TrimSpace(os.Getenv("AUTH_TRUSTED_ORIGINS")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if origin := strings.TrimSpace(part); origin != "" {
				envOpts = append(envOpts, WithTrustedOrigins(origin))
			}
		}
	}

	pol := DefaultPasswordPolicy()
	polConfigured := false
	if raw := strings.TrimSpace(os.Getenv("AUTH_PASSWORD_MIN_LENGTH")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("auth: invalid AUTH_PASSWORD_MIN_LENGTH %q", raw)
		}
		pol.MinLength = n
		polConfigured = true
	}
	if raw := strings.TrimSpace(os.Getenv("AUTH_PASSWORD_REQUIRE_UPPER")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("auth: invalid AUTH_PASSWORD_REQUIRE_UPPER %q: %w", raw, err)
		}
		pol.RequireUppercase = v
		polConfigured = true
	}
	if raw := strings.TrimSpace(os.Getenv("AUTH_PASSWORD_REQUIRE_DIGIT")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("auth: invalid AUTH_PASSWORD_REQUIRE_DIGIT %q: %w", raw, err)
		}
		pol.RequireDigit = v
		polConfigured = true
	}
	if raw := strings.TrimSpace(os.Getenv("AUTH_PASSWORD_REQUIRE_SYMBOL")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("auth: invalid AUTH_PASSWORD_REQUIRE_SYMBOL %q: %w", raw, err)
		}
		pol.RequireSymbol = v
		polConfigured = true
	}
	if polConfigured {
		envOpts = append(envOpts, WithPasswordPolicy(pol))
	}

	gID := strings.TrimSpace(os.Getenv("AUTH_GOOGLE_CLIENT_ID"))
	gSecret := strings.TrimSpace(os.Getenv("AUTH_GOOGLE_CLIENT_SECRET"))
	gRedirect := strings.TrimSpace(os.Getenv("AUTH_GOOGLE_REDIRECT_URL"))
	if gID != "" || gSecret != "" {
		if gID == "" || gSecret == "" || gRedirect == "" {
			return nil, errors.New("auth: AUTH_GOOGLE_CLIENT_ID, AUTH_GOOGLE_CLIENT_SECRET, and AUTH_GOOGLE_REDIRECT_URL must all be set to enable google login")
		}
		envOpts = append(envOpts, WithGoogle(GoogleConfig{
			ClientID:     gID,
			ClientSecret: gSecret,
			RedirectURL:  gRedirect,
		}))
	}

	combined := append(envOpts, opts...)
	return New(pool, combined...)
}

// Migrate runs the embedded idempotent PostgreSQL schema migration.
func (a *Auth) Migrate(ctx context.Context) error {
	return a.repo.Migrate(ctx)
}

// Close stops background session cleanup goroutines created by pgxstore.
func (a *Auth) Close() {
	if a.pgSessionStore != nil {
		a.pgSessionStore.StopCleanup()
	}
}

// GoogleEnabled reports whether Google OAuth2 login is configured.
func (a *Auth) GoogleEnabled() bool {
	return a.oauthGoogle != nil
}

// SessionManager exposes the underlying scs.SessionManager for advanced cookie or session customization.
func (a *Auth) SessionManager() *scs.SessionManager {
	return a.session
}

func (a *Auth) acquireArgon2(ctx context.Context) error {
	select {
	case a.argon2Sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Auth) hashPassword(ctx context.Context, password string) (string, error) {
	if err := a.acquireArgon2(ctx); err != nil {
		return "", err
	}
	defer func() { <-a.argon2Sem }()
	return HashPassword(password, a.cfg.argon2Params)
}

func (a *Auth) verifyPassword(ctx context.Context, password, encodedHash string) (bool, error) {
	if err := a.acquireArgon2(ctx); err != nil {
		return false, err
	}
	defer func() { <-a.argon2Sem }()
	return VerifyPassword(password, encodedHash)
}

// Register validates input, hashes the password with Argon2id, and creates a new local user with the default role.
func (a *Auth) Register(ctx context.Context, in RegisterInput) (*User, error) {
	email, err := normalizeEmail(in.Email)
	if err != nil {
		return nil, err
	}

	username, err := normalizeOptionalUsername(in.Username)
	if err != nil {
		return nil, err
	}

	if err := a.cfg.passwordValidator(in.Password); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	hash, err := a.hashPassword(ctx, in.Password)
	if err != nil {
		return nil, err
	}

	rec, err := a.repo.CreateUser(ctx, email, username, hash, a.cfg.defaultRole)
	if err != nil {
		return nil, err
	}

	user := rec.toUser()
	if a.cfg.onRegister != nil {
		if err := a.cfg.onRegister(ctx, AuthEvent{User: user, Provider: ProviderPassword}); err != nil {
			a.logger.Error("onRegister hook failed", "user_id", user.ID, "err", err)
			return user, err
		}
	}

	return user, nil
}

// Authenticate verifies an email or username and password, returning the matched User.
func (a *Auth) Authenticate(ctx context.Context, identifier, password string) (*User, error) {
	id := strings.TrimSpace(identifier)
	if id == "" || password == "" || len(password) > maxAuthPasswordBytes {
		_, _ = a.verifyPassword(ctx, "", a.dummyPasswordHash)
		return nil, ErrInvalidCredentials
	}

	rec, err := a.repo.FindByIdentifier(ctx, id)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			_, _ = a.verifyPassword(ctx, "", a.dummyPasswordHash)
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	if rec.PasswordHash == nil || *rec.PasswordHash == "" {
		_, _ = a.verifyPassword(ctx, "", a.dummyPasswordHash)
		return nil, ErrInvalidCredentials
	}

	ok, err := a.verifyPassword(ctx, password, *rec.PasswordHash)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrInvalidCredentials
	}

	return rec.toUser(), nil
}

// GetUserByID fetches a user by UUID.
func (a *Auth) GetUserByID(ctx context.Context, id string) (*User, error) {
	rec, err := a.repo.FindByID(ctx, id)
	if err != nil {
		return nil, err
	}
	return rec.toUser(), nil
}

// SetUsername updates a user's unique case-insensitive username.
func (a *Auth) SetUsername(ctx context.Context, userID, username string) (*User, error) {
	trimmed := strings.TrimSpace(username)
	if !usernamePattern.MatchString(trimmed) {
		return nil, fmt.Errorf("%w: username must be 3-32 characters using letters, numbers, '.', '_' or '-'", ErrInvalidInput)
	}
	rec, err := a.repo.SetUsername(ctx, userID, trimmed)
	if err != nil {
		return nil, err
	}
	return rec.toUser(), nil
}

// SetRole updates a user's role, validating against WithRoleHierarchy when configured.
func (a *Auth) SetRole(ctx context.Context, userID, role string) (*User, error) {
	normalized, err := normalizeRole(role)
	if err != nil {
		return nil, err
	}
	if len(a.roleRanks) > 0 {
		if _, ok := a.roleRanks[normalized]; !ok {
			return nil, fmt.Errorf("%w: unknown role %q", ErrInvalidInput, normalized)
		}
	}
	rec, err := a.repo.SetRole(ctx, userID, normalized)
	if err != nil {
		return nil, err
	}
	return rec.toUser(), nil
}

// SetPassword validates and hashes newPassword, incrementing session_version to revoke active sessions.
func (a *Auth) SetPassword(ctx context.Context, userID, newPassword string) error {
	if err := a.cfg.passwordValidator(newPassword); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	hash, err := a.hashPassword(ctx, newPassword)
	if err != nil {
		return err
	}
	return a.repo.SetPasswordHash(ctx, userID, hash)
}

// ChangePassword verifies currentPassword before applying SetPassword and revoking existing sessions.
func (a *Auth) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	if currentPassword == "" || len(currentPassword) > maxAuthPasswordBytes {
		_, _ = a.verifyPassword(ctx, "", a.dummyPasswordHash)
		return ErrInvalidCredentials
	}
	rec, err := a.repo.FindByID(ctx, userID)
	if err != nil {
		return err
	}
	if rec.PasswordHash == nil || *rec.PasswordHash == "" {
		_, _ = a.verifyPassword(ctx, "", a.dummyPasswordHash)
		return ErrInvalidCredentials
	}
	ok, err := a.verifyPassword(ctx, currentPassword, *rec.PasswordHash)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidCredentials
	}
	return a.SetPassword(ctx, userID, newPassword)
}

// LoginSession rotates the session token, clears prior keys, and binds the session to userID and its session_version.
func (a *Auth) LoginSession(ctx context.Context, userID string) error {
	rec, err := a.repo.FindByID(ctx, userID)
	if err != nil {
		return err
	}
	return a.loginSessionWithVersion(ctx, rec.ID, rec.SessionVersion)
}

func (a *Auth) loginSessionWithVersion(ctx context.Context, userID string, sessionVersion int) error {
	if err := a.session.RenewToken(ctx); err != nil {
		return err
	}
	if err := a.session.Clear(ctx); err != nil {
		return err
	}
	a.session.Put(ctx, sessionKeyUserID, userID)
	a.session.Put(ctx, sessionKeyVersion, sessionVersion)
	return nil
}

// LogoutSession destroys the active server-side session and fires the OnLogout hook when configured.
func (a *Auth) LogoutSession(ctx context.Context) error {
	userID := a.session.GetString(ctx, sessionKeyUserID)
	if err := a.session.Destroy(ctx); err != nil {
		return err
	}
	if userID != "" && a.cfg.onLogout != nil {
		if err := a.cfg.onLogout(ctx, userID); err != nil {
			a.logger.Error("onLogout hook failed", "user_id", userID, "err", err)
			return err
		}
	}
	return nil
}

func normalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > 254 {
		return "", fmt.Errorf("%w: invalid email address", ErrInvalidInput)
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email {
		return "", fmt.Errorf("%w: invalid email address", ErrInvalidInput)
	}
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") {
		return "", fmt.Errorf("%w: invalid email address", ErrInvalidInput)
	}
	return email, nil
}

func normalizeOptionalUsername(raw string) (*string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if !usernamePattern.MatchString(trimmed) {
		return nil, fmt.Errorf("%w: username must be 3-32 characters using letters, numbers, '.', '_' or '-'", ErrInvalidInput)
	}
	return &trimmed, nil
}

func normalizeRole(raw string) (string, error) {
	role := strings.ToLower(strings.TrimSpace(raw))
	if !rolePattern.MatchString(role) {
		return "", fmt.Errorf("%w: role must be 1-64 characters using lowercase letters, numbers, '.', '_' or '-'", ErrInvalidInput)
	}
	return role, nil
}
