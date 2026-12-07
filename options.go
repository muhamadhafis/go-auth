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

// Authentication provider names reported in AuthEvent.Provider.
const (
	ProviderPassword = "password"
	ProviderGoogle   = "google"
)

// GoogleConfig holds OAuth2 credentials for enabling Google sign-in.
type GoogleConfig struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
}

// OAuthProfile carries display metadata returned by an OAuth2 provider.
type OAuthProfile struct {
	Name      string
	AvatarURL string
}

// AuthEvent is delivered to OnRegister and OnLogin lifecycle hooks.
type AuthEvent struct {
	User     *User
	Provider string
	Profile  *OAuthProfile
}

// ErrorHandlerFunc writes an HTTP error response when an auth handler or middleware fails.
type ErrorHandlerFunc func(w http.ResponseWriter, r *http.Request, err error)

// Option customizes an Auth instance constructed via New or NewFromEnv.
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
	passwordPolicy    PasswordPolicy
	passwordValidator func(password string) error
	defaultRole       string
	defaultRoleSet    bool
	roleHierarchy     []string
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
		passwordPolicy:    DefaultPasswordPolicy(),
		defaultRole:       "user",
		logger:            slog.Default(),
		googleEndpoint:    google.Endpoint,
		googleUserInfoURL: defaultGoogleUserInfoURL,
	}
}

// WithGoogle enables Google OAuth2 + PKCE login.
func WithGoogle(cfg GoogleConfig) Option {
	return func(c *config) {
		copied := cfg
		c.google = &copied
	}
}

// WithCookieSecure sets the Secure flag on the session cookie (defaults to true).
func WithCookieSecure(secure bool) Option {
	return func(c *config) {
		c.cookieSecure = secure
	}
}

// WithCookieName overrides the session cookie name (defaults to "auth_session").
func WithCookieName(name string) Option {
	return func(c *config) {
		if name != "" {
			c.cookieName = name
		}
	}
}

// WithSessionLifetime sets the absolute maximum session lifetime (defaults to 7 days).
func WithSessionLifetime(d time.Duration) Option {
	return func(c *config) {
		if d > 0 {
			c.sessionLifetime = d
		}
	}
}

// WithIdleTimeout sets the sliding inactivity timeout for sessions (defaults to 24 hours).
func WithIdleTimeout(d time.Duration) Option {
	return func(c *config) {
		if d >= 0 {
			c.idleTimeout = d
		}
	}
}

// WithSessionStore replaces the default PostgreSQL SCS session store (for example, with Redis).
func WithSessionStore(store scs.Store) Option {
	return func(c *config) {
		c.sessionStore = store
	}
}

// WithSuccessRedirect sets the post-OAuth redirect path on success (defaults to "/").
func WithSuccessRedirect(path string) Option {
	return func(c *config) {
		if path != "" {
			c.successRedirect = path
		}
	}
}

// WithErrorRedirect sets the post-OAuth redirect path on failure (defaults to "/?auth_error=1").
func WithErrorRedirect(path string) Option {
	return func(c *config) {
		if path != "" {
			c.errorRedirect = path
		}
	}
}

// WithTrustedOrigins adds trusted origins allowed through http.CrossOriginProtection.
func WithTrustedOrigins(origins ...string) Option {
	return func(c *config) {
		c.trustedOrigins = append(c.trustedOrigins, origins...)
	}
}

// WithArgon2Params overrides the Argon2id hashing parameters for newly hashed passwords.
func WithArgon2Params(params Argon2Params) Option {
	return func(c *config) {
		c.argon2Params = params
	}
}

// WithPasswordPolicy configures length and character-class rules for Register, SetPassword, and ChangePassword.
func WithPasswordPolicy(policy PasswordPolicy) Option {
	return func(c *config) {
		c.passwordPolicy = policy
		c.passwordValidator = nil
	}
}

// WithPasswordValidator sets a fully custom password validation function, overriding WithPasswordPolicy.
func WithPasswordValidator(fn func(password string) error) Option {
	return func(c *config) {
		if fn != nil {
			c.passwordValidator = fn
		}
	}
}

// WithDefaultRole sets the role assigned to newly registered local and OAuth users (defaults to "user",
// or the lowest role in WithRoleHierarchy when not explicitly set).
func WithDefaultRole(role string) Option {
	return func(c *config) {
		c.defaultRole = role
		c.defaultRoleSet = true
	}
}

// WithRoleHierarchy defines ordered roles from lowest to highest privilege for RequireMinRole and SetRole validation.
func WithRoleHierarchy(roles ...string) Option {
	return func(c *config) {
		c.roleHierarchy = append([]string(nil), roles...)
	}
}

// WithErrorHandler overrides the default JSON error responses across handlers and middleware.
func WithErrorHandler(fn ErrorHandlerFunc) Option {
	return func(c *config) {
		c.errorHandler = fn
	}
}

// WithLogger sets the structured logger used for internal warnings and errors.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// WithOnRegister registers a hook invoked after a new user account is persisted.
func WithOnRegister(fn func(ctx context.Context, ev AuthEvent) error) Option {
	return func(c *config) {
		c.onRegister = fn
	}
}

// WithOnLogin registers a hook invoked after a session is created on register, login, or OAuth sign-in.
func WithOnLogin(fn func(ctx context.Context, ev AuthEvent) error) Option {
	return func(c *config) {
		c.onLogin = fn
	}
}

// WithOnLogout registers a hook invoked after an authenticated session is destroyed.
func WithOnLogout(fn func(ctx context.Context, userID string) error) Option {
	return func(c *config) {
		c.onLogout = fn
	}
}
