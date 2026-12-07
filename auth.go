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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/alexedwards/scs/pgxstore"
	"github.com/alexedwards/scs/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2"
)

const (
	sessionKeyUserID        = "auth_user_id"
	sessionKeyOAuthState    = "auth_oauth_state"
	sessionKeyOAuthVerifier = "auth_oauth_verifier"
	sessionKeyOAuthExp      = "auth_oauth_exp"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`)

type User struct {
	ID          string    `json:"id"`
	Username    *string   `json:"username,omitempty"`
	Email       string    `json:"email"`
	HasPassword bool      `json:"has_password"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type RegisterInput struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type Auth struct {
	cfg            config
	repo           userRepository
	session        *scs.SessionManager
	pgSessionStore *pgxstore.PostgresStore
	oauthGoogle    *oauth2.Config
	csrf           *http.CrossOriginProtection
	logger         *slog.Logger
}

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

	a := &Auth{
		cfg:            cfg,
		repo:           repo,
		session:        sm,
		pgSessionStore: pgSessionStore,
		oauthGoogle:    oauthGoogle,
		csrf:           csrf,
		logger:         cfg.logger,
	}

	sm.ErrorFunc = func(w http.ResponseWriter, r *http.Request, err error) {
		a.logger.Error("session error", "err", err)
		a.handleError(w, r, err)
	}

	return a, nil
}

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

func (a *Auth) Migrate(ctx context.Context) error {
	return a.repo.Migrate(ctx)
}

func (a *Auth) Close() {
	if a.pgSessionStore != nil {
		a.pgSessionStore.StopCleanup()
	}
}

func (a *Auth) GoogleEnabled() bool {
	return a.oauthGoogle != nil
}

func (a *Auth) SessionManager() *scs.SessionManager {
	return a.session
}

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

	hash, err := HashPassword(in.Password, a.cfg.argon2Params)
	if err != nil {
		return nil, err
	}

	rec, err := a.repo.CreateUser(ctx, email, username, hash)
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

func (a *Auth) Authenticate(ctx context.Context, identifier, password string) (*User, error) {
	id := strings.TrimSpace(identifier)
	if id == "" || password == "" {
		_, _ = VerifyPassword(password, dummyPasswordHash)
		return nil, ErrInvalidCredentials
	}

	rec, err := a.repo.FindByIdentifier(ctx, id)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			_, _ = VerifyPassword(password, dummyPasswordHash)
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	if rec.PasswordHash == nil || *rec.PasswordHash == "" {
		_, _ = VerifyPassword(password, dummyPasswordHash)
		return nil, ErrInvalidCredentials
	}

	ok, err := VerifyPassword(password, *rec.PasswordHash)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrInvalidCredentials
	}

	return rec.toUser(), nil
}

func (a *Auth) GetUserByID(ctx context.Context, id string) (*User, error) {
	rec, err := a.repo.FindByID(ctx, id)
	if err != nil {
		return nil, err
	}
	return rec.toUser(), nil
}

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

func (a *Auth) SetPassword(ctx context.Context, userID, newPassword string) error {
	if err := a.cfg.passwordValidator(newPassword); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	hash, err := HashPassword(newPassword, a.cfg.argon2Params)
	if err != nil {
		return err
	}
	return a.repo.SetPasswordHash(ctx, userID, hash)
}

func (a *Auth) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	rec, err := a.repo.FindByID(ctx, userID)
	if err != nil {
		return err
	}
	if rec.PasswordHash == nil || *rec.PasswordHash == "" {
		_, _ = VerifyPassword(currentPassword, dummyPasswordHash)
		return ErrInvalidCredentials
	}
	ok, err := VerifyPassword(currentPassword, *rec.PasswordHash)
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidCredentials
	}
	return a.SetPassword(ctx, userID, newPassword)
}

func (a *Auth) LoginSession(ctx context.Context, userID string) error {
	if err := a.session.RenewToken(ctx); err != nil {
		return err
	}
	a.session.Put(ctx, sessionKeyUserID, userID)
	return nil
}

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

func defaultPasswordValidator(password string) error {
	n := utf8.RuneCountInString(password)
	if n < 8 || n > 128 {
		return errors.New("password must be between 8 and 128 characters")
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
