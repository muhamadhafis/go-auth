package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	auth "github.com/muhamadhafis/go-auth"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgreSQLIntegration(t *testing.T) {
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("pgxpool.New failed: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("pool.Ping failed: %v", err)
	}

	if strings.Contains(strings.ToLower(auth.MigrationSQL()), "public.") {
		t.Fatal("MigrationSQL must not hardcode public. schema prefix")
	}

	a, err := auth.New(
		pool,
		auth.WithCookieSecure(false),
		auth.WithRoleHierarchy("staff", "supervisor", "manager", "director", "admin"),
	)
	if err != nil {
		t.Fatalf("auth.New failed: %v", err)
	}
	t.Cleanup(a.Close)

	if err := a.Migrate(ctx); err != nil {
		t.Fatalf("first Migrate failed: %v", err)
	}
	if err := a.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate (idempotency check) failed: %v", err)
	}

	cleanupUsers := func() {
		_, _ = pool.Exec(ctx, "DELETE FROM auth_users WHERE LOWER(email) IN ($1, $2) OR LOWER(username) IN ($3, $4)",
			"int_alice@example.com", "int_oauth@example.com", "int_alice", "int_alice_renamed")
	}
	cleanupUsers()
	t.Cleanup(cleanupUsers)

	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
	mux.Handle("GET /api/protected", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"user": u})
	})))
	mux.Handle("GET /api/manager", a.RequireMinRole("manager")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"user": u})
	})))

	srv := httptest.NewServer(a.Middleware(mux))
	defer srv.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New failed: %v", err)
	}
	client := &http.Client{Jar: jar}

	jar2, _ := cookiejar.New(nil)
	client2 := &http.Client{Jar: jar2}

	regPayload, _ := json.Marshal(map[string]string{
		"username": "int_alice",
		"email":    "INT_Alice@example.com",
		"password": "pgpassword1234",
	})
	regResp, err := client.Post(srv.URL+"/auth/register", "application/json", bytes.NewReader(regPayload))
	if err != nil {
		t.Fatalf("POST /auth/register failed: %v", err)
	}
	var regBody struct {
		User auth.User `json:"user"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&regBody)
	regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated || regBody.User.Role != "staff" {
		t.Fatalf("expected 201 with default role staff on register, got status=%d role=%q", regResp.StatusCode, regBody.User.Role)
	}

	srvURL, _ := url.Parse(srv.URL)
	cookies1 := jar.Cookies(srvURL)
	if len(cookies1) == 0 {
		t.Fatal("expected session cookie after register")
	}
	token1 := cookies1[0].Value

	var sessionCount int
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM sessions WHERE token = $1", token1).Scan(&sessionCount); err != nil {
		t.Fatalf("query sessions table failed: %v", err)
	}
	if sessionCount != 1 {
		t.Fatalf("expected 1 persisted session row, got %d", sessionCount)
	}

	logoutResp, err := client.Post(srv.URL+"/auth/logout", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("POST /auth/logout failed: %v", err)
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", logoutResp.StatusCode)
	}

	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM sessions WHERE token = $1", token1).Scan(&sessionCount); err != nil {
		t.Fatalf("query sessions after logout failed: %v", err)
	}
	if sessionCount != 0 {
		t.Fatalf("expected session row deleted on logout, got %d", sessionCount)
	}

	protUnauth, err := client.Get(srv.URL + "/api/protected")
	if err != nil {
		t.Fatalf("GET /api/protected failed: %v", err)
	}
	protUnauth.Body.Close()
	if protUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", protUnauth.StatusCode)
	}

	loginPayload, _ := json.Marshal(map[string]string{
		"identifier": "INT_ALICE",
		"password":   "pgpassword1234",
	})
	loginResp, err := client.Post(srv.URL+"/auth/login", "application/json", bytes.NewReader(loginPayload))
	if err != nil {
		t.Fatalf("POST /auth/login failed: %v", err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on username login, got %d", loginResp.StatusCode)
	}

	loginResp2, err := client2.Post(srv.URL+"/auth/login", "application/json", bytes.NewReader(loginPayload))
	if err != nil {
		t.Fatalf("second device POST /auth/login failed: %v", err)
	}
	loginResp2.Body.Close()
	if loginResp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on second device login, got %d", loginResp2.StatusCode)
	}

	token2 := jar.Cookies(srvURL)[0].Value
	if token2 == "" || token2 == token1 {
		t.Fatalf("expected RenewToken to issue distinct session token, old=%q new=%q", token1, token2)
	}

	// RBAC check against PostgreSQL: staff gets 403, after SetRole("director") gets 200.
	mgrDenied, _ := client.Get(srv.URL + "/api/manager")
	mgrDenied.Body.Close()
	if mgrDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /api/manager for staff, got %d", mgrDenied.StatusCode)
	}
	if _, err := a.SetRole(ctx, regBody.User.ID, "director"); err != nil {
		t.Fatalf("SetRole failed: %v", err)
	}
	mgrAllowed, _ := client.Get(srv.URL + "/api/manager")
	mgrAllowed.Body.Close()
	if mgrAllowed.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/manager for director, got %d", mgrAllowed.StatusCode)
	}

	if _, err := a.SetUsername(ctx, regBody.User.ID, "int_alice_renamed"); err != nil {
		t.Fatalf("SetUsername failed: %v", err)
	}
	if err := a.ChangePassword(ctx, regBody.User.ID, "pgpassword1234", "newpgpassword1234"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}

	// Active session on client2 must be revoked immediately after password change.
	revokedResp, _ := client2.Get(srv.URL + "/api/protected")
	revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on client2 after password change, got %d", revokedResp.StatusCode)
	}

	if _, err := a.Authenticate(ctx, "int_alice_renamed", "newpgpassword1234"); err != nil {
		t.Fatalf("Authenticate after SetUsername + ChangePassword failed: %v", err)
	}
}
