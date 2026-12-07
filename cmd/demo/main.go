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
	"strings"
	"syscall"
	"time"

	auth "auth-go"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed ui/index.html
var indexHTML []byte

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
		auth.WithOnRegister(func(_ context.Context, ev auth.AuthEvent) error {
			logger.Info("hook onRegister", "user_id", ev.User.ID, "provider", ev.Provider)
			return nil
		}),
		auth.WithOnLogin(func(_ context.Context, ev auth.AuthEvent) error {
			logger.Info("hook onLogin", "user_id", ev.User.ID, "provider", ev.Provider)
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

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))

	mux.Handle("GET /api/protected", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := auth.UserFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"message": "authenticated access granted",
			"user":    user,
		})
	})))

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
			status := http.StatusInternalServerError
			switch {
			case errors.Is(err, auth.ErrInvalidInput):
				status = http.StatusBadRequest
			case errors.Is(err, auth.ErrUsernameTaken):
				status = http.StatusConflict
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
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
			status := http.StatusInternalServerError
			switch {
			case errors.Is(err, auth.ErrInvalidInput):
				status = http.StatusBadRequest
			case errors.Is(err, auth.ErrInvalidCredentials):
				status = http.StatusUnauthorized
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})))

	csrf := http.NewCrossOriginProtection()
	srv := &http.Server{
		Addr:              addr,
		Handler:           csrf.Handler(a.Middleware(mux)),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Info("demo server listening", "addr", addr, "google_enabled", a.GoogleEnabled())
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server error", "err", err)
		os.Exit(1)
	}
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
