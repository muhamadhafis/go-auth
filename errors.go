package auth

import "errors"

// Sentinel errors returned by Auth methods and mapped by the default HTTP error handler.
var (
	// ErrInvalidCredentials indicates a wrong identifier/password or non-password account.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrEmailTaken indicates the email address is already registered.
	ErrEmailTaken = errors.New("email already registered")
	// ErrUsernameTaken indicates the username is already taken (case-insensitive).
	ErrUsernameTaken = errors.New("username already taken")
	// ErrInvalidInput indicates a failed validation or malformed JSON payload.
	ErrInvalidInput = errors.New("invalid input")
	// ErrUnauthenticated indicates no valid active session was found.
	ErrUnauthenticated = errors.New("authentication required")
	// ErrForbidden indicates the authenticated user lacks the required role.
	ErrForbidden = errors.New("insufficient permissions")
	// ErrGoogleDisabled indicates Google OAuth2 endpoints were called while disabled.
	ErrGoogleDisabled = errors.New("google login is not enabled")
	// ErrEmailNotVerified indicates Google returned an unverified email address.
	ErrEmailNotVerified = errors.New("google account email is not verified")
	// ErrAccountLinkBlocked prevents auto-linking OAuth onto an unverified local account.
	ErrAccountLinkBlocked = errors.New("cannot link oauth account to unverified local account")
	// ErrOAuthStateMismatch indicates a missing, invalid, replayed, or expired OAuth state.
	ErrOAuthStateMismatch = errors.New("invalid or expired oauth state")
	// ErrUserNotFound indicates no user matched the requested ID or identifier.
	ErrUserNotFound = errors.New("user not found")
)
