package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const maxJSONBodyBytes = 64 << 10

type userContextKey struct{}
type sessionLoadedContextKey struct{}
type csrfCheckedContextKey struct{}

// ContextWithUser returns a copy of ctx carrying u, primarily for unit testing consumer handlers.
func ContextWithUser(ctx context.Context, u *User) context.Context {
	return context.WithValue(ctx, userContextKey{}, u)
}

// UserFromContext extracts the authenticated User attached by Middleware or ContextWithUser.
func UserFromContext(ctx context.Context) (*User, bool) {
	u, ok := ctx.Value(userContextKey{}).(*User)
	return u, ok && u != nil
}

// Handler returns an http.Handler serving /register, /login, /logout, /me, /providers,
// /google/login, and /google/callback with no-store headers, CSRF protection, and session loading.
func (a *Auth) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register", a.handleRegister)
	mux.HandleFunc("POST /login", a.handleLogin)
	mux.HandleFunc("POST /logout", a.handleLogout)
	mux.HandleFunc("GET /me", a.handleMe)
	mux.HandleFunc("GET /providers", a.handleProviders)
	mux.HandleFunc("GET /google/login", a.handleGoogleLogin)
	mux.HandleFunc("GET /google/callback", a.handleGoogleCallback)

	withSession := a.session.LoadAndSave(mux)
	sessionGuard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if loaded, _ := r.Context().Value(sessionLoadedContextKey{}).(bool); loaded {
			mux.ServeHTTP(w, r)
			return
		}
		withSession.ServeHTTP(w, r)
	})

	withCSRF := a.csrf.Handler(sessionGuard)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if checked, _ := r.Context().Value(csrfCheckedContextKey{}).(bool); checked {
			sessionGuard.ServeHTTP(w, r)
			return
		}
		withCSRF.ServeHTTP(w, r)
	})
}

// Middleware enforces http.CrossOriginProtection, loads the server-side session, validates
// session_version, and attaches the authenticated *User to the request context.
func (a *Auth) Middleware(next http.Handler) http.Handler {
	withSession := a.session.LoadAndSave(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), sessionLoadedContextKey{}, true)
		ctx = context.WithValue(ctx, csrfCheckedContextKey{}, true)
		r = r.WithContext(ctx)

		if userID := a.session.GetString(r.Context(), sessionKeyUserID); userID != "" {
			rec, err := a.repo.FindByID(r.Context(), userID)
			switch {
			case err == nil:
				if a.session.GetInt(r.Context(), sessionKeyVersion) != rec.SessionVersion {
					_ = a.session.Destroy(r.Context())
				} else {
					r = r.WithContext(ContextWithUser(r.Context(), rec.toUser()))
				}
			case errors.Is(err, ErrUserNotFound):
				_ = a.session.Destroy(r.Context())
			default:
				a.logger.Error("session user hydration failed", "user_id", userID, "err", err)
				a.handleError(w, r, err)
				return
			}
		}
		next.ServeHTTP(w, r)
	}))

	return a.csrf.Handler(withSession)
}

// RequireAuth rejects requests without an authenticated user in context (401 Unauthorized).
func (a *Auth) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := UserFromContext(r.Context()); !ok {
			a.handleError(w, r, ErrUnauthenticated)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireRoles allows only authenticated users whose Role matches one of roles (403 Forbidden otherwise).
func (a *Auth) RequireRoles(roles ...string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		if norm, err := normalizeRole(r); err == nil {
			allowed[norm] = struct{}{}
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := UserFromContext(r.Context())
			if !ok {
				a.handleError(w, r, ErrUnauthenticated)
				return
			}
			if _, ok := allowed[strings.ToLower(strings.TrimSpace(user.Role))]; !ok {
				a.handleError(w, r, ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireMinRole allows authenticated users at or above minRole in WithRoleHierarchy (fails closed with 403).
func (a *Auth) RequireMinRole(minRole string) func(http.Handler) http.Handler {
	normMin := strings.ToLower(strings.TrimSpace(minRole))

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, ok := UserFromContext(r.Context())
			if !ok {
				a.handleError(w, r, ErrUnauthenticated)
				return
			}
			if len(a.roleRanks) == 0 {
				a.logger.Error("RequireMinRole called without WithRoleHierarchy configured", "min_role", minRole)
				a.handleError(w, r, ErrForbidden)
				return
			}
			minRank, okMin := a.roleRanks[normMin]
			userRank, okUser := a.roleRanks[strings.ToLower(strings.TrimSpace(user.Role))]
			if !okMin || !okUser || userRank < minRank {
				a.handleError(w, r, ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (a *Auth) handleRegister(w http.ResponseWriter, r *http.Request) {
	var in RegisterInput
	if err := decodeJSON(w, r, &in); err != nil {
		a.handleError(w, r, err)
		return
	}

	user, err := a.Register(r.Context(), in)
	if err != nil {
		a.handleError(w, r, err)
		return
	}

	if err := a.LoginSession(r.Context(), user.ID); err != nil {
		a.logger.Error("session creation failed after register", "user_id", user.ID, "err", err)
		a.handleError(w, r, err)
		return
	}

	if a.cfg.onLogin != nil {
		if err := a.cfg.onLogin(r.Context(), AuthEvent{User: user, Provider: ProviderPassword}); err != nil {
			a.logger.Error("onLogin hook failed after register", "user_id", user.ID, "err", err)
		}
	}

	writeJSON(w, http.StatusCreated, map[string]any{"user": user})
}

type loginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

func (a *Auth) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		a.handleError(w, r, err)
		return
	}

	user, err := a.Authenticate(r.Context(), req.Identifier, req.Password)
	if err != nil {
		a.handleError(w, r, err)
		return
	}

	if err := a.LoginSession(r.Context(), user.ID); err != nil {
		a.logger.Error("session creation failed after login", "user_id", user.ID, "err", err)
		a.handleError(w, r, err)
		return
	}

	if a.cfg.onLogin != nil {
		if err := a.cfg.onLogin(r.Context(), AuthEvent{User: user, Provider: ProviderPassword}); err != nil {
			a.logger.Error("onLogin hook failed after login", "user_id", user.ID, "err", err)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (a *Auth) handleLogout(w http.ResponseWriter, r *http.Request) {
	if err := a.LogoutSession(r.Context()); err != nil {
		a.handleError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *Auth) handleMe(w http.ResponseWriter, r *http.Request) {
	if user, ok := UserFromContext(r.Context()); ok {
		writeJSON(w, http.StatusOK, map[string]any{"user": user})
		return
	}

	userID := a.session.GetString(r.Context(), sessionKeyUserID)
	if userID == "" {
		a.handleError(w, r, ErrUnauthenticated)
		return
	}

	rec, err := a.repo.FindByID(r.Context(), userID)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			_ = a.session.Destroy(r.Context())
			a.handleError(w, r, ErrUnauthenticated)
			return
		}
		a.handleError(w, r, err)
		return
	}
	if a.session.GetInt(r.Context(), sessionKeyVersion) != rec.SessionVersion {
		_ = a.session.Destroy(r.Context())
		a.handleError(w, r, ErrUnauthenticated)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"user": rec.toUser()})
}

func (a *Auth) handleProviders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{
		"password": true,
		"google":   a.GoogleEnabled(),
	})
}

func (a *Auth) handleError(w http.ResponseWriter, r *http.Request, err error) {
	if a.cfg.errorHandler != nil {
		a.cfg.errorHandler(w, r, err)
		return
	}
	defaultErrorHandler(w, r, err)
}

func defaultErrorHandler(w http.ResponseWriter, _ *http.Request, err error) {
	status := http.StatusInternalServerError
	msg := "internal server error"

	switch {
	case errors.Is(err, ErrInvalidInput):
		status = http.StatusBadRequest
		msg = err.Error()
	case errors.Is(err, ErrInvalidCredentials):
		status = http.StatusUnauthorized
		msg = ErrInvalidCredentials.Error()
	case errors.Is(err, ErrUnauthenticated):
		status = http.StatusUnauthorized
		msg = ErrUnauthenticated.Error()
	case errors.Is(err, ErrForbidden):
		status = http.StatusForbidden
		msg = ErrForbidden.Error()
	case errors.Is(err, ErrGoogleDisabled):
		status = http.StatusNotFound
		msg = ErrGoogleDisabled.Error()
	case errors.Is(err, ErrUserNotFound):
		status = http.StatusNotFound
		msg = ErrUserNotFound.Error()
	case errors.Is(err, ErrEmailTaken):
		status = http.StatusConflict
		msg = ErrEmailTaken.Error()
	case errors.Is(err, ErrUsernameTaken):
		status = http.StatusConflict
		msg = ErrUsernameTaken.Error()
	case errors.Is(err, ErrAccountLinkBlocked):
		status = http.StatusConflict
		msg = ErrAccountLinkBlocked.Error()
	}

	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: body must contain a single JSON object", ErrInvalidInput)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
