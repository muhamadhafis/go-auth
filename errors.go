package auth

import "errors"

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrEmailTaken         = errors.New("email already registered")
	ErrUsernameTaken      = errors.New("username already taken")
	ErrInvalidInput       = errors.New("invalid input")
	ErrUnauthenticated    = errors.New("authentication required")
	ErrGoogleDisabled     = errors.New("google login is not enabled")
	ErrEmailNotVerified   = errors.New("google account email is not verified")
	ErrOAuthStateMismatch = errors.New("invalid or expired oauth state")
	ErrUserNotFound       = errors.New("user not found")
)
