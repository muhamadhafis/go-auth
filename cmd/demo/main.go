package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	auth "github.com/muhamadhafis/go-auth"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed ui/index.html
var indexHTML []byte

var demoRoles = []string{"staff", "supervisor", "manager", "director", "admin"}

type demoPolicyPayload struct {
	MinLength        int  `json:"min_length"`
	MaxLength        int  `json:"max_length"`
	RequireUppercase bool `json:"require_uppercase"`
	RequireDigit     bool `json:"require_digit"`
	RequireSymbol    bool `json:"require_symbol"`
}

type demoConfigPayload struct {
	Roles             []string          `json:"roles"`
	RoleSwitchEnabled bool              `json:"role_switch_enabled"`
	PasswordPolicy    demoPolicyPayload `json:"password_policy"`
}

func main() {
	loadDotEnv(".env")

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dbURL := envOrDefault("DATABASE_URL", "postgres://auth:auth@localhost:5432/auth_go?sslmode=disable")
	addr := envOrDefault("APP_ADDR", ":8080")

	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		logger.Error("connect postgres failed", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		logger.Error("ping postgres failed", "err", err)
		os.Exit(1)
	}

	opts := []auth.Option{
		auth.WithLogger(logger),
		auth.WithRoleHierarchy(demoRoles...),
		auth.WithOnRegister(func(_ context.Context, ev auth.AuthEvent) error {
			logger.Info("hook onRegister", "user_id", ev.User.ID, "role", ev.User.Role, "provider", ev.Provider)
			return nil
		}),
		auth.WithOnLogin(func(_ context.Context, ev auth.AuthEvent) error {
			logger.Info("hook onLogin", "user_id", ev.User.ID, "role", ev.User.Role, "provider", ev.Provider)
			return nil
		}),
		auth.WithOnLogout(func(_ context.Context, userID string) error {
			logger.Info("hook onLogout", "user_id", userID)
			return nil
		}),
	}
	if strings.TrimSpace(os.Getenv("AUTH_COOKIE_SECURE")) == "" {
		opts = append([]auth.Option{auth.WithCookieSecure(false)}, opts...)
	}

	a, err := auth.NewFromEnv(pool, opts...)
	if err != nil {
		logger.Error("init auth failed", "err", err)
		os.Exit(1)
	}
	defer a.Close()

	if err := a.Migrate(ctx); err != nil {
		logger.Error("migrate failed", "err", err)
		os.Exit(1)
	}

	demoCfg := demoConfigPayload{
		Roles:             demoRoles,
		RoleSwitchEnabled: envBool("DEMO_ALLOW_ROLE_SWITCH", false),
		PasswordPolicy:    readDemoPasswordPolicy(),
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           newDemoHandler(a, logger, demoCfg),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Info("demo server listening",
		"addr", addr,
		"google_enabled", a.GoogleEnabled(),
		"demo_role_switch", demoCfg.RoleSwitchEnabled,
	)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server error", "err", err)
		os.Exit(1)
	}
}

func newDemoHandler(a *auth.Auth, logger *slog.Logger, cfg demoConfigPayload) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))

	mux.HandleFunc("GET /api/demo/config", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, cfg)
	})

	mux.Handle("GET /api/protected", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.UserFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"message": "authenticated access granted",
			"user":    user,
		})
	})))

	mux.Handle("GET /api/manager", a.RequireMinRole("manager")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.UserFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"message": "manager-level access granted (manager/director/admin)",
			"user":    user,
		})
	})))

	mux.Handle("GET /api/audit", a.RequireRoles("supervisor", "director")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.UserFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"message": "audit role access granted (supervisor/director)",
			"user":    user,
		})
	})))

	// DEMO ONLY: gated behind DEMO_ALLOW_ROLE_SWITCH=true so production consumers never expose self-promotion.
	if cfg.RoleSwitchEnabled {
		mux.Handle("POST /api/demo/role", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, _ := auth.UserFromContext(r.Context())
			var body struct {
				Role string `json:"role"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
				return
			}
			updated, err := a.SetRole(r.Context(), user.ID, body.Role)
			if err != nil {
				if errors.Is(err, auth.ErrInvalidInput) {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				logger.Error("demo role switch failed", "user_id", user.ID, "err", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"user": updated})
		})))
	}

	mux.Handle("POST /api/account/username", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.UserFromContext(r.Context())
		var body struct {
			Username string `json:"username"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
			return
		}
		updated, err := a.SetUsername(r.Context(), user.ID, body.Username)
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrInvalidInput):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			case errors.Is(err, auth.ErrUsernameTaken):
				writeJSON(w, http.StatusConflict, map[string]string{"error": auth.ErrUsernameTaken.Error()})
			default:
				logger.Error("set username failed", "user_id", user.ID, "err", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": updated})
	})))

	mux.Handle("POST /api/account/password", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.UserFromContext(r.Context())
		var body struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
			return
		}
		var err error
		if user.HasPassword {
			err = a.ChangePassword(r.Context(), user.ID, body.CurrentPassword, body.NewPassword)
		} else {
			err = a.SetPassword(r.Context(), user.ID, body.NewPassword)
		}
		if err != nil {
			switch {
			case errors.Is(err, auth.ErrInvalidInput):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			case errors.Is(err, auth.ErrInvalidCredentials):
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": auth.ErrInvalidCredentials.Error()})
			default:
				logger.Error("update password failed", "user_id", user.ID, "err", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
			}
			return
		}
		// Rotate current browser session to the new session_version while other devices stay revoked.
		if err := a.LoginSession(r.Context(), user.ID); err != nil {
			logger.Error("rotate session after password update failed", "user_id", user.ID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal server error"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})))

	return a.Middleware(mux)
}

func readDemoPasswordPolicy() demoPolicyPayload {
	def := auth.DefaultPasswordPolicy()
	p := demoPolicyPayload{
		MinLength:        def.MinLength,
		MaxLength:        def.MaxLength,
		RequireUppercase: def.RequireUppercase,
		RequireDigit:     def.RequireDigit,
		RequireSymbol:    def.RequireSymbol,
	}
	if raw := strings.TrimSpace(os.Getenv("AUTH_PASSWORD_MIN_LENGTH")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			p.MinLength = n
		}
	}
	p.RequireUppercase = envBool("AUTH_PASSWORD_REQUIRE_UPPER", p.RequireUppercase)
	p.RequireDigit = envBool("AUTH_PASSWORD_REQUIRE_DIGIT", p.RequireDigit)
	p.RequireSymbol = envBool("AUTH_PASSWORD_REQUIRE_SYMBOL", p.RequireSymbol)
	return p
}

func envBool(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return v
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func loadDotEnv(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k != "" && os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
