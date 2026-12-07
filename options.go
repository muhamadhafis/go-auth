package auth

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/alexedwards/scs/v2"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	ProviderPassword = "password"
	ProviderGoogle   = "google"
)

type GoogleConfig struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
}

type OAuthProfile struct {
	Name      string
	AvatarURL string
}

type AuthEvent struct {
	User     *User
	Provider string
	Profile  *OAuthProfile
}

type ErrorHandlerFunc func(w http.ResponseWriter, r *http.Request, err error)

type Option func(*config)

type config struct {
	google            *GoogleConfig
	cookieSecure      bool
	cookieName        string
	sessionLifetime   time.Duration
	idleTimeout       time.Duration
	sessionStore      scs.Store
	successRedirect   string
	errorRedirect     string
	trustedOrigins    []string
	argon2Params      Argon2Params
	passwordValidator func(password string) error
	errorHandler      ErrorHandlerFunc
	logger            *slog.Logger
	onRegister        func(ctx context.Context, ev AuthEvent) error
	onLogin           func(ctx context.Context, ev AuthEvent) error
	onLogout          func(ctx context.Context, userID string) error

	repo              userRepository
	googleEndpoint    oauth2.Endpoint
	googleUserInfoURL string
	googleHTTPClient  *http.Client
}

func defaultConfig() config {
	return config{
		cookieSecure:      true,
		cookieName:        "auth_session",
		sessionLifetime:   7 * 24 * time.Hour,
		idleTimeout:       24 * time.Hour,
		successRedirect:   "/",
		errorRedirect:     "/?auth_error=1",
		argon2Params:      DefaultArgon2Params(),
		passwordValidator: defaultPasswordValidator,
		logger:            slog.Default(),
		googleEndpoint:    google.Endpoint,
		googleUserInfoURL: defaultGoogleUserInfoURL,
	}
}

func WithGoogle(cfg GoogleConfig) Option {
	return func(c *config) {
		copied := cfg
		c.google = &copied
	}
}

func WithCookieSecure(secure bool) Option {
	return func(c *config) {
		c.cookieSecure = secure
	}
}

func WithCookieName(name string) Option {
	return func(c *config) {
		if name != "" {
			c.cookieName = name
		}
	}
}

func WithSessionLifetime(d time.Duration) Option {
	return func(c *config) {
		if d > 0 {
			c.sessionLifetime = d
		}
	}
}

func WithIdleTimeout(d time.Duration) Option {
	return func(c *config) {
		if d >= 0 {
			c.idleTimeout = d
		}
	}
}

func WithSessionStore(store scs.Store) Option {
	return func(c *config) {
		c.sessionStore = store
	}
}

func WithSuccessRedirect(path string) Option {
	return func(c *config) {
		if path != "" {
			c.successRedirect = path
		}
	}
}

func WithErrorRedirect(path string) Option {
	return func(c *config) {
		if path != "" {
			c.errorRedirect = path
		}
	}
}

func WithTrustedOrigins(origins ...string) Option {
	return func(c *config) {
		c.trustedOrigins = append(c.trustedOrigins, origins...)
	}
}

func WithArgon2Params(params Argon2Params) Option {
	return func(c *config) {
		c.argon2Params = params
	}
}

func WithPasswordValidator(fn func(password string) error) Option {
	return func(c *config) {
		if fn != nil {
			c.passwordValidator = fn
		}
	}
}

func WithErrorHandler(fn ErrorHandlerFunc) Option {
	return func(c *config) {
		c.errorHandler = fn
	}
}

func WithLogger(logger *slog.Logger) Option {
	return func(c *config) {
		if logger != nil {
			c.logger = logger
		}
	}
}

func WithOnRegister(fn func(ctx context.Context, ev AuthEvent) error) Option {
	return func(c *config) {
		c.onRegister = fn
	}
}

func WithOnLogin(fn func(ctx context.Context, ev AuthEvent) error) Option {
	return func(c *config) {
		c.onLogin = fn
	}
}

func WithOnLogout(fn func(ctx context.Context, userID string) error) Option {
	return func(c *config) {
		c.onLogout = fn
	}
}
