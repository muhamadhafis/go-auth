package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexedwards/scs/v2/memstore"
	"golang.org/x/oauth2"
)

type memoryRepo struct {
	mu       sync.Mutex
	seq      int
	users    map[string]*userRecord
	oauth    map[string]string
	migrated bool
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{
		users: make(map[string]*userRecord),
		oauth: make(map[string]string),
	}
}

func (m *memoryRepo) Migrate(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.migrated = true
	return nil
}

func (m *memoryRepo) CreateUser(_ context.Context, email string, username *string, passwordHash, role string) (*userRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, u := range m.users {
		if strings.EqualFold(u.Email, email) {
			return nil, ErrEmailTaken
		}
		if username != nil && u.Username != nil && strings.EqualFold(*u.Username, *username) {
			return nil, ErrUsernameTaken
		}
	}

	m.seq++
	now := time.Now().UTC()
	hashCopy := passwordHash
	var unameCopy *string
	if username != nil {
		v := *username
		unameCopy = &v
	}
	rec := &userRecord{
		ID:             fmt.Sprintf("user-%d", m.seq),
		Username:       unameCopy,
		Email:          email,
		EmailVerified:  false,
		Role:           role,
		PasswordHash:   &hashCopy,
		SessionVersion: 1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	m.users[rec.ID] = rec
	return cloneRecord(rec), nil
}

func (m *memoryRepo) FindByIdentifier(_ context.Context, identifier string) (*userRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, u := range m.users {
		if strings.EqualFold(u.Email, identifier) {
			return cloneRecord(u), nil
		}
		if u.Username != nil && strings.EqualFold(*u.Username, identifier) {
			return cloneRecord(u), nil
		}
	}
	return nil, ErrUserNotFound
}

func (m *memoryRepo) FindByID(_ context.Context, id string) (*userRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, ok := m.users[id]
	if !ok {
		return nil, ErrUserNotFound
	}
	return cloneRecord(u), nil
}

func (m *memoryRepo) SetUsername(_ context.Context, userID, username string) (*userRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, ok := m.users[userID]
	if !ok {
		return nil, ErrUserNotFound
	}
	for id, other := range m.users {
		if id != userID && other.Username != nil && strings.EqualFold(*other.Username, username) {
			return nil, ErrUsernameTaken
		}
	}
	v := username
	u.Username = &v
	u.UpdatedAt = time.Now().UTC()
	return cloneRecord(u), nil
}

func (m *memoryRepo) SetRole(_ context.Context, userID, role string) (*userRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, ok := m.users[userID]
	if !ok {
		return nil, ErrUserNotFound
	}
	u.Role = role
	u.UpdatedAt = time.Now().UTC()
	return cloneRecord(u), nil
}

func (m *memoryRepo) SetPasswordHash(_ context.Context, userID, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, ok := m.users[userID]
	if !ok {
		return ErrUserNotFound
	}
	h := passwordHash
	u.PasswordHash = &h
	u.SessionVersion++
	u.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *memoryRepo) FindOrCreateOAuthUser(_ context.Context, provider, providerUserID, email, defaultRole string) (*userRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := provider + ":" + providerUserID
	if uid, ok := m.oauth[key]; ok {
		return cloneRecord(m.users[uid]), false, nil
	}

	for _, u := range m.users {
		if strings.EqualFold(u.Email, email) {
			if !u.EmailVerified {
				return nil, false, ErrAccountLinkBlocked
			}
			m.oauth[key] = u.ID
			return cloneRecord(u), false, nil
		}
	}

	m.seq++
	now := time.Now().UTC()
	rec := &userRecord{
		ID:             fmt.Sprintf("user-%d", m.seq),
		Email:          email,
		EmailVerified:  true,
		Role:           defaultRole,
		SessionVersion: 1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	m.users[rec.ID] = rec
	m.oauth[key] = rec.ID
	return cloneRecord(rec), true, nil
}

func (m *memoryRepo) markEmailVerified(userID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[userID]; ok {
		u.EmailVerified = true
	}
}

func (m *memoryRepo) deleteUser(userID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.users, userID)
}

func cloneRecord(r *userRecord) *userRecord {
	cp := *r
	if r.Username != nil {
		v := *r.Username
		cp.Username = &v
	}
	if r.PasswordHash != nil {
		v := *r.PasswordHash
		cp.PasswordHash = &v
	}
	return &cp
}

func withTestRepo(repo userRepository) Option {
	return func(c *config) {
		c.repo = repo
	}
}

func withGoogleTestEndpoints(endpoint oauth2.Endpoint, userInfoURL string, client *http.Client) Option {
	return func(c *config) {
		c.googleEndpoint = endpoint
		c.googleUserInfoURL = userInfoURL
		c.googleHTTPClient = client
	}
}

func newCookieClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New failed: %v", err)
	}
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newTestAppWithRepo(t *testing.T, opts ...Option) (*Auth, *memoryRepo, *httptest.Server, *http.Client) {
	t.Helper()
	repo := newMemoryRepo()
	baseOpts := []Option{
		withTestRepo(repo),
		WithSessionStore(memstore.New()),
		WithCookieSecure(false),
	}
	a, err := New(nil, append(baseOpts, opts...)...)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(a.Close)

	mux := http.NewServeMux()
	mux.Handle("/auth/", http.StripPrefix("/auth", a.Handler()))
	mux.Handle("GET /api/protected", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := UserFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"user": u})
	})))
	mux.Handle("POST /api/mutate", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})))
	mux.Handle("POST /api/session-tag", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.SessionManager().Put(r.Context(), "tenant_id", "acme")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})))
	mux.Handle("GET /api/session-tag", a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"tenant_id": a.SessionManager().GetString(r.Context(), "tenant_id"),
		})
	})))
	mux.Handle("GET /api/manager", a.RequireMinRole("manager")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := UserFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"user": u})
	})))
	mux.Handle("GET /api/exact-roles", a.RequireRoles("supervisor", "director")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := UserFromContext(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"user": u})
	})))

	srv := httptest.NewServer(a.Middleware(mux))
	t.Cleanup(srv.Close)

	return a, repo, srv, newCookieClient(t)
}

func newTestApp(t *testing.T, opts ...Option) (*Auth, *httptest.Server, *http.Client) {
	t.Helper()
	a, _, srv, client := newTestAppWithRepo(t, opts...)
	return a, srv, client
}

func postJSON(t *testing.T, client *http.Client, target string, payload any) *http.Response {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("NewRequest failed: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do failed: %v", err)
	}
	return resp
}

func TestRegisterLoginLogoutAndHooks(t *testing.T) {
	var registerEvents []AuthEvent
	var loginEvents []AuthEvent
	var logoutIDs []string

	_, srv, client := newTestApp(t,
		WithOnRegister(func(_ context.Context, ev AuthEvent) error {
			registerEvents = append(registerEvents, ev)
			return nil
		}),
		WithOnLogin(func(_ context.Context, ev AuthEvent) error {
			loginEvents = append(loginEvents, ev)
			return nil
		}),
		WithOnLogout(func(_ context.Context, userID string) error {
			logoutIDs = append(logoutIDs, userID)
			return nil
		}),
	)

	shortPw := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "short@example.com",
		"password": "short11char",
	})
	shortPw.Body.Close()
	if shortPw.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on <12-char password, got %d", shortPw.StatusCode)
	}

	resp := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"username": "Alice_01",
		"email":    "Alice@Example.com",
		"password": "password1234",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on register, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected security headers on /auth/register, got cache=%q nosniff=%q",
			resp.Header.Get("Cache-Control"), resp.Header.Get("X-Content-Type-Options"))
	}

	var regBody struct {
		User User `json:"user"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&regBody); err != nil {
		t.Fatalf("decode register response failed: %v", err)
	}
	if regBody.User.Email != "alice@example.com" || regBody.User.Username == nil || *regBody.User.Username != "Alice_01" ||
		!regBody.User.HasPassword || regBody.User.Role != "user" || regBody.User.EmailVerified {
		t.Fatalf("unexpected registered user: %+v", regBody.User)
	}
	if len(registerEvents) != 1 || registerEvents[0].Provider != ProviderPassword {
		t.Fatalf("expected 1 password register hook event, got %+v", registerEvents)
	}

	dupEmail := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "ALICE@example.com",
		"password": "password1234",
	})
	dupEmail.Body.Close()
	if dupEmail.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate email, got %d", dupEmail.StatusCode)
	}

	dupUsername := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"username": "alice_01",
		"email":    "other@example.com",
		"password": "password1234",
	})
	dupUsername.Body.Close()
	if dupUsername.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate username, got %d", dupUsername.StatusCode)
	}

	badUsername := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"username": "not@allowed",
		"email":    "bad@example.com",
		"password": "password1234",
	})
	badUsername.Body.Close()
	if badUsername.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on username containing @, got %d", badUsername.StatusCode)
	}

	roleInjection := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "hacker@example.com",
		"password": "password1234",
		"role":     "admin",
	})
	roleInjection.Body.Close()
	if roleInjection.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unknown role field in public register, got %d", roleInjection.StatusCode)
	}

	noUname := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "nouser@example.com",
		"password": "password1234",
	})
	var noUnameBody struct {
		User User `json:"user"`
	}
	_ = json.NewDecoder(noUname.Body).Decode(&noUnameBody)
	noUname.Body.Close()
	if noUname.StatusCode != http.StatusCreated || noUnameBody.User.Username != nil {
		t.Fatalf("expected 201 with nil username, got status=%d user=%+v", noUname.StatusCode, noUnameBody.User)
	}

	protResp, err := client.Get(srv.URL + "/api/protected")
	if err != nil {
		t.Fatalf("protected request failed: %v", err)
	}
	protResp.Body.Close()
	if protResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on protected route after register, got %d", protResp.StatusCode)
	}

	logoutResp := postJSON(t, client, srv.URL+"/auth/logout", map[string]any{})
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", logoutResp.StatusCode)
	}
	if len(logoutIDs) != 1 {
		t.Fatalf("expected 1 logout hook invocation, got %v", logoutIDs)
	}

	meAfterLogout, err := client.Get(srv.URL + "/auth/me")
	if err != nil {
		t.Fatalf("GET /auth/me failed: %v", err)
	}
	meAfterLogout.Body.Close()
	if meAfterLogout.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", meAfterLogout.StatusCode)
	}

	loginUname := postJSON(t, client, srv.URL+"/auth/login", map[string]string{
		"identifier": "alice_01",
		"password":   "password1234",
	})
	loginUname.Body.Close()
	if loginUname.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login by username, got %d", loginUname.StatusCode)
	}

	loginEmail := postJSON(t, client, srv.URL+"/auth/login", map[string]string{
		"identifier": "ALICE@EXAMPLE.COM",
		"password":   "password1234",
	})
	loginEmail.Body.Close()
	if loginEmail.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login by email, got %d", loginEmail.StatusCode)
	}

	wrongPw := postJSON(t, client, srv.URL+"/auth/login", map[string]string{
		"identifier": "alice_01",
		"password":   "wrongpassword12",
	})
	var errBody map[string]string
	_ = json.NewDecoder(wrongPw.Body).Decode(&errBody)
	wrongPw.Body.Close()
	if wrongPw.StatusCode != http.StatusUnauthorized || errBody["error"] != ErrInvalidCredentials.Error() {
		t.Fatalf("expected 401 invalid credentials, got status=%d body=%v", wrongPw.StatusCode, errBody)
	}

	if len(loginEvents) < 3 {
		t.Fatalf("expected login hooks for register + logins, got %d", len(loginEvents))
	}
}

func TestCSRFMiddlewareProtectsAuthAndConsumerRoutes(t *testing.T) {
	_, srv, client := newTestApp(t, WithTrustedOrigins("https://trusted.example.com"))

	regResp := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "csrf@example.com",
		"password": "password1234",
	})
	regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on register, got %d", regResp.StatusCode)
	}

	for _, path := range []string{"/auth/login", "/api/mutate"} {
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(`{"identifier":"a","password":"b"}`))
		if err != nil {
			t.Fatalf("NewRequest failed: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Origin", "https://evil.example.com")

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Do failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for cross-site POST to %s, got %d", path, resp.StatusCode)
		}
	}

	trustedReq, err := http.NewRequest(http.MethodPost, srv.URL+"/api/mutate", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("NewRequest failed: %v", err)
	}
	trustedReq.Header.Set("Content-Type", "application/json")
	trustedReq.Header.Set("Sec-Fetch-Site", "cross-site")
	trustedReq.Header.Set("Origin", "https://trusted.example.com")

	trustedResp, err := client.Do(trustedReq)
	if err != nil {
		t.Fatalf("Do failed: %v", err)
	}
	trustedResp.Body.Close()
	if trustedResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for trusted origin POST to /api/mutate, got %d", trustedResp.StatusCode)
	}
}

func TestSessionClearsPriorDataAndRevokesOnPasswordChange(t *testing.T) {
	a, repo, srv, client1 := newTestAppWithRepo(t)
	client2 := newCookieClient(t)
	srvURL, _ := url.Parse(srv.URL)

	regA := postJSON(t, client1, srv.URL+"/auth/register", map[string]string{
		"email":    "alice@example.com",
		"password": "alicepassword12",
	})
	var bodyA struct {
		User User `json:"user"`
	}
	_ = json.NewDecoder(regA.Body).Decode(&bodyA)
	regA.Body.Close()

	// Populate custom session key as Alice.
	tagResp := postJSON(t, client1, srv.URL+"/api/session-tag", map[string]any{})
	tagResp.Body.Close()
	if tagResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 setting session tag, got %d", tagResp.StatusCode)
	}
	tokenBeforeSwitch := client1.Jar.Cookies(srvURL)[0].Value

	// Log in as Alice on a second device too.
	loginDevice2 := postJSON(t, client2, srv.URL+"/auth/login", map[string]string{
		"identifier": "alice@example.com",
		"password":   "alicepassword12",
	})
	loginDevice2.Body.Close()
	if loginDevice2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for device2 login, got %d", loginDevice2.StatusCode)
	}

	// Change Alice's password: device2's active session must be revoked immediately.
	if err := a.ChangePassword(context.Background(), bodyA.User.ID, "alicepassword12", "alicenewpass12"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	protDev2, err := client2.Get(srv.URL + "/api/protected")
	if err != nil {
		t.Fatalf("GET /api/protected failed: %v", err)
	}
	protDev2.Body.Close()
	if protDev2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on device2 after password change, got %d", protDev2.StatusCode)
	}
	meDev2, _ := client2.Get(srv.URL + "/auth/me")
	meDev2.Body.Close()
	if meDev2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /auth/me for device2 after password change, got %d", meDev2.StatusCode)
	}

	// Register Bob in client1 without logging out first -> token rotates and Alice's tenant_id is wiped.
	regB := postJSON(t, client1, srv.URL+"/auth/register", map[string]string{
		"email":    "bob@example.com",
		"password": "bobpassword123",
	})
	var bodyB struct {
		User User `json:"user"`
	}
	_ = json.NewDecoder(regB.Body).Decode(&bodyB)
	regB.Body.Close()
	if regB.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for Bob register, got %d", regB.StatusCode)
	}
	tokenAfterSwitch := client1.Jar.Cookies(srvURL)[0].Value
	if tokenAfterSwitch == "" || tokenAfterSwitch == tokenBeforeSwitch {
		t.Fatalf("expected session token rotation on user switch, before=%q after=%q", tokenBeforeSwitch, tokenAfterSwitch)
	}

	tagCheck, err := client1.Get(srv.URL + "/api/session-tag")
	if err != nil {
		t.Fatalf("GET /api/session-tag failed: %v", err)
	}
	var tagData map[string]string
	_ = json.NewDecoder(tagCheck.Body).Decode(&tagData)
	tagCheck.Body.Close()
	if tagData["tenant_id"] != "" {
		t.Fatalf("expected prior user's tenant_id to be cleared on login, got %q", tagData["tenant_id"])
	}

	// Deleting Bob from the store must invalidate his active session.
	repo.deleteUser(bodyB.User.ID)
	protAfterDelete, _ := client1.Get(srv.URL + "/api/protected")
	protAfterDelete.Body.Close()
	if protAfterDelete.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after deleting active user, got %d", protAfterDelete.StatusCode)
	}
}

func TestRBACHierarchyAndRoles(t *testing.T) {
	a, _, srv, client := newTestAppWithRepo(t,
		WithRoleHierarchy("staff", "supervisor", "manager", "director", "admin"),
	)

	// Unauthenticated request gets 401.
	unauthMgr, _ := client.Get(srv.URL + "/api/manager")
	unauthMgr.Body.Close()
	if unauthMgr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated manager route, got %d", unauthMgr.StatusCode)
	}

	// Registered user defaults to lowest hierarchy role ("staff").
	regResp := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "staff@example.com",
		"password": "staffpassword12",
	})
	var regBody struct {
		User User `json:"user"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&regBody)
	regResp.Body.Close()
	if regBody.User.Role != "staff" {
		t.Fatalf("expected default role 'staff', got %q", regBody.User.Role)
	}

	ctx := context.Background()
	if _, err := a.SetRole(ctx, regBody.User.ID, "unknown_role"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for unknown role, got %v", err)
	}

	cases := []struct {
		role        string
		wantManager int
		wantExact   int
	}{
		{"staff", http.StatusForbidden, http.StatusForbidden},
		{"supervisor", http.StatusForbidden, http.StatusOK},
		{"manager", http.StatusOK, http.StatusForbidden},
		{"director", http.StatusOK, http.StatusOK},
		{"admin", http.StatusOK, http.StatusForbidden},
	}

	for _, tc := range cases {
		updated, err := a.SetRole(ctx, regBody.User.ID, tc.role)
		if err != nil || updated.Role != tc.role {
			t.Fatalf("SetRole(%q) failed: user=%+v err=%v", tc.role, updated, err)
		}

		mgrResp, err := client.Get(srv.URL + "/api/manager")
		if err != nil {
			t.Fatalf("GET /api/manager failed: %v", err)
		}
		mgrResp.Body.Close()
		if mgrResp.StatusCode != tc.wantManager {
			t.Fatalf("role=%s /api/manager: want %d got %d", tc.role, tc.wantManager, mgrResp.StatusCode)
		}

		exactResp, err := client.Get(srv.URL + "/api/exact-roles")
		if err != nil {
			t.Fatalf("GET /api/exact-roles failed: %v", err)
		}
		exactResp.Body.Close()
		if exactResp.StatusCode != tc.wantExact {
			t.Fatalf("role=%s /api/exact-roles: want %d got %d", tc.role, tc.wantExact, exactResp.StatusCode)
		}
	}

	// Fail closed when RequireMinRole is used without WithRoleHierarchy.
	noHier, _ := New(nil, withTestRepo(newMemoryRepo()), WithSessionStore(memstore.New()), WithCookieSecure(false))
	t.Cleanup(noHier.Close)
	h := noHier.RequireMinRole("manager")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/manager", nil)
	req = req.WithContext(ContextWithUser(req.Context(), &User{ID: "u1", Role: "admin"}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 fail-closed when hierarchy not configured, got %d", rec.Code)
	}

	// Invalid hierarchy configs fail fast in New().
	if _, err := New(nil, withTestRepo(newMemoryRepo()), WithSessionStore(memstore.New()), WithRoleHierarchy("a", "a")); err == nil {
		t.Fatal("expected duplicate role in hierarchy to fail")
	}
	if _, err := New(nil, withTestRepo(newMemoryRepo()), WithSessionStore(memstore.New()), WithRoleHierarchy("staff", "manager"), WithDefaultRole("admin")); err == nil {
		t.Fatal("expected default role outside hierarchy to fail")
	}
}

func TestHeadlessMaintenanceContextHelperAndCustomErrorHandler(t *testing.T) {
	customErrCalled := false
	customArgon := Argon2Params{
		Memory:      24576,
		Iterations:  3,
		Parallelism: 1,
		SaltLength:  16,
		KeyLength:   32,
	}
	a, _, _ := newTestApp(t,
		WithArgon2Params(customArgon),
		WithPasswordPolicy(PasswordPolicy{
			MinLength:        12,
			RequireUppercase: true,
			RequireDigit:     true,
			RequireSymbol:    true,
		}),
		WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, err error) {
			customErrCalled = true
			writeJSON(w, http.StatusTeapot, map[string]string{"custom": err.Error()})
		}),
	)

	if !strings.Contains(a.dummyPasswordHash, "m=24576,t=3,p=1") {
		t.Fatalf("expected dummyPasswordHash to match custom Argon2 params, got %q", a.dummyPasswordHash)
	}

	ctx := context.Background()
	if _, err := a.Register(ctx, RegisterInput{Email: "weak@example.com", Password: "lowercaseonly12"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput from strict password policy, got %v", err)
	}

	user, err := a.Register(ctx, RegisterInput{Email: "dev@example.com", Password: "StrongPass123!"})
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	updated, err := a.SetUsername(ctx, user.ID, "dev_user")
	if err != nil || updated.Username == nil || *updated.Username != "dev_user" {
		t.Fatalf("SetUsername failed: user=%+v err=%v", updated, err)
	}

	if err := a.ChangePassword(ctx, user.ID, "wrong-current", "NewStrong123!"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong current password, got %v", err)
	}
	if err := a.ChangePassword(ctx, user.ID, "StrongPass123!", "NewStrong123!"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if _, err := a.Authenticate(ctx, "dev_user", "NewStrong123!"); err != nil {
		t.Fatalf("Authenticate with changed password failed: %v", err)
	}

	protected := a.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := UserFromContext(r.Context())
		if !ok || u.ID != "mock-id" {
			t.Fatalf("expected mock user in context, got ok=%v user=%+v", ok, u)
		}
		w.WriteHeader(http.StatusOK)
	}))

	recUnauth := httptest.NewRecorder()
	protected.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "/secret", nil))
	if !customErrCalled || recUnauth.Code != http.StatusTeapot {
		t.Fatalf("expected custom error handler on RequireAuth, got called=%v code=%d", customErrCalled, recUnauth.Code)
	}

	recAuth := httptest.NewRecorder()
	reqAuth := httptest.NewRequest(http.MethodGet, "/secret", nil)
	reqAuth = reqAuth.WithContext(ContextWithUser(reqAuth.Context(), &User{ID: "mock-id", Email: "mock@example.com"}))
	protected.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("expected 200 with ContextWithUser without session middleware, got %d", recAuth.Code)
	}
}

func TestGoogleDisabledByDefault(t *testing.T) {
	_, srv, client := newTestApp(t)

	provResp, err := client.Get(srv.URL + "/auth/providers")
	if err != nil {
		t.Fatalf("GET /auth/providers failed: %v", err)
	}
	var providers map[string]bool
	_ = json.NewDecoder(provResp.Body).Decode(&providers)
	provResp.Body.Close()
	if !providers["password"] || providers["google"] {
		t.Fatalf("unexpected providers payload: %+v", providers)
	}

	for _, path := range []string{"/auth/google/login", "/auth/google/callback"} {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for %s when google disabled, got %d", path, resp.StatusCode)
		}
	}
}

func TestGoogleOAuthPKCEFlowPreATOAndReplaySecurity(t *testing.T) {
	var expectedChallenge string
	mockInfo := googleUserInfo{
		Sub:           "google-sub-123",
		Email:         "guser@example.com",
		EmailVerified: true,
		Name:          "Google User",
		Picture:       "https://example.com/avatar.png",
	}

	googleMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if verifier == "" || gotChallenge != expectedChallenge {
				http.Error(w, "pkce mismatch", http.StatusBadRequest)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"access_token": "mock-access-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer mock-access-token" {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			writeJSON(w, http.StatusOK, mockInfo)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(googleMock.Close)

	var registerEvs []AuthEvent
	var loginEvs []AuthEvent

	endpoint := oauth2.Endpoint{
		AuthURL:  googleMock.URL + "/auth",
		TokenURL: googleMock.URL + "/token",
	}

	a, repo, srv, client := newTestAppWithRepo(t,
		WithGoogle(GoogleConfig{
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			RedirectURL:  "http://localhost/auth/google/callback",
		}),
		withGoogleTestEndpoints(endpoint, googleMock.URL+"/userinfo", googleMock.Client()),
		WithSuccessRedirect("/dashboard"),
		WithErrorRedirect("/login?err=oauth"),
		WithRoleHierarchy("staff", "manager"),
		WithOnRegister(func(_ context.Context, ev AuthEvent) error {
			registerEvs = append(registerEvs, ev)
			return nil
		}),
		WithOnLogin(func(_ context.Context, ev AuthEvent) error {
			loginEvs = append(loginEvs, ev)
			return nil
		}),
	)

	startOAuth := func() (state string) {
		startResp, err := client.Get(srv.URL + "/auth/google/login")
		if err != nil {
			t.Fatalf("GET /auth/google/login failed: %v", err)
		}
		startResp.Body.Close()
		if startResp.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 redirect to Google, got %d", startResp.StatusCode)
		}
		if startResp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("expected Cache-Control: no-store on google login redirect")
		}
		loc, err := url.Parse(startResp.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse redirect location failed: %v", err)
		}
		state = loc.Query().Get("state")
		expectedChallenge = loc.Query().Get("code_challenge")
		if state == "" || expectedChallenge == "" || loc.Query().Get("code_challenge_method") != "S256" {
			t.Fatalf("missing PKCE/state params in auth URL: %s", loc.String())
		}
		return state
	}

	// First-time Google signup creates verified user with default hierarchy role.
	state := startOAuth()

	// Stray error callback with wrong state must NOT wipe pending OAuth state.
	strayErr, _ := client.Get(srv.URL + "/auth/google/callback?error=access_denied&state=wrong-state")
	strayErr.Body.Close()
	if strayErr.Header.Get("Location") != "/login?err=oauth" {
		t.Fatalf("expected error redirect for stray error param, got %q", strayErr.Header.Get("Location"))
	}

	cbURL := srv.URL + "/auth/google/callback?code=valid-code&state=" + url.QueryEscape(state)
	cbResp, err := client.Get(cbURL)
	if err != nil {
		t.Fatalf("callback failed: %v", err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound || cbResp.Header.Get("Location") != "/dashboard" {
		t.Fatalf("expected 302 to /dashboard, got status=%d loc=%q", cbResp.StatusCode, cbResp.Header.Get("Location"))
	}
	if len(registerEvs) != 1 || registerEvs[0].Provider != ProviderGoogle || registerEvs[0].Profile == nil || registerEvs[0].Profile.Name != "Google User" {
		t.Fatalf("unexpected google register event: %+v", registerEvs)
	}

	// Replaying the exact same callback URL must fail after state consumption.
	replayResp, _ := client.Get(cbURL)
	replayResp.Body.Close()
	if replayResp.Header.Get("Location") != "/login?err=oauth" {
		t.Fatalf("expected replay callback to redirect to error page, got %q", replayResp.Header.Get("Location"))
	}

	meResp, err := client.Get(srv.URL + "/auth/me")
	if err != nil {
		t.Fatalf("GET /auth/me failed: %v", err)
	}
	var meBody struct {
		User User `json:"user"`
	}
	_ = json.NewDecoder(meResp.Body).Decode(&meBody)
	meResp.Body.Close()
	if meResp.StatusCode != http.StatusOK || meBody.User.Username != nil || meBody.User.HasPassword ||
		!meBody.User.EmailVerified || meBody.User.Role != "staff" {
		t.Fatalf("unexpected Google-first user: status=%d user=%+v", meResp.StatusCode, meBody.User)
	}

	// Password login and local register hijack against Google-only account must be blocked.
	pwLogin := postJSON(t, client, srv.URL+"/auth/login", map[string]string{
		"identifier": "guser@example.com",
		"password":   "anypassword12",
	})
	pwLogin.Body.Close()
	if pwLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when password-logging into google-only user, got %d", pwLogin.StatusCode)
	}

	hijackReg := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "guser@example.com",
		"password": "attackerpassword12",
	})
	hijackReg.Body.Close()
	if hijackReg.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 blocking register takeover of google email, got %d", hijackReg.StatusCode)
	}

	logoutResp := postJSON(t, client, srv.URL+"/auth/logout", map[string]any{})
	logoutResp.Body.Close()

	// Pre-Account Takeover guard: unverified local account MUST NOT auto-link to Google login.
	localReg := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"username": "linked_local",
		"email":    "linked@example.com",
		"password": "localpassword12",
	})
	var localUser struct {
		User User `json:"user"`
	}
	_ = json.NewDecoder(localReg.Body).Decode(&localUser)
	localReg.Body.Close()
	logout2 := postJSON(t, client, srv.URL+"/auth/logout", map[string]any{})
	logout2.Body.Close()

	// Unverified Google email must be rejected.
	mockInfo = googleUserInfo{
		Sub:           "google-sub-unverified",
		Email:         "linked@example.com",
		EmailVerified: false,
		Name:          "Unverified",
	}
	unverState := startOAuth()
	unverCB, _ := client.Get(srv.URL + "/auth/google/callback?code=valid-code&state=" + url.QueryEscape(unverState))
	unverCB.Body.Close()
	if unverCB.Header.Get("Location") != "/login?err=oauth" {
		t.Fatalf("expected error redirect for unverified Google email, got %q", unverCB.Header.Get("Location"))
	}

	// Pre-Account Takeover guard: unverified local account MUST NOT auto-link to Google login.
	mockInfo = googleUserInfo{
		Sub:           "google-sub-preato",
		Email:         "linked@example.com",
		EmailVerified: true,
		Name:          "Victim",
	}
	preATOState := startOAuth()
	preATOCB, _ := client.Get(srv.URL + "/auth/google/callback?code=valid-code&state=" + url.QueryEscape(preATOState))
	preATOCB.Body.Close()
	if preATOCB.Header.Get("Location") != "/login?err=oauth" {
		t.Fatalf("expected Pre-ATO auto-link to unverified local account to be blocked, got %q", preATOCB.Header.Get("Location"))
	}
	mePreATO, _ := client.Get(srv.URL + "/auth/me")
	mePreATO.Body.Close()
	if mePreATO.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected victim NOT to be logged into attacker's unverified account, got %d", mePreATO.StatusCode)
	}

	// Once local email is marked verified, Google linking succeeds without firing OnRegister.
	repo.markEmailVerified(localUser.User.ID)
	regCountBeforeLink := len(registerEvs)
	linkState := startOAuth()
	linkCB, _ := client.Get(srv.URL + "/auth/google/callback?code=valid-code&state=" + url.QueryEscape(linkState))
	linkCB.Body.Close()
	if linkCB.Header.Get("Location") != "/dashboard" {
		t.Fatalf("expected verified email account to link cleanly, got %q", linkCB.Header.Get("Location"))
	}
	if len(registerEvs) != regCountBeforeLink {
		t.Fatal("expected OnRegister NOT to fire when linking to existing verified user")
	}

	meLinked, _ := client.Get(srv.URL + "/auth/me")
	var meLinkedBody struct {
		User User `json:"user"`
	}
	_ = json.NewDecoder(meLinked.Body).Decode(&meLinkedBody)
	meLinked.Body.Close()
	if meLinkedBody.User.ID != localUser.User.ID {
		t.Fatalf("expected linked user ID %s, got %s", localUser.User.ID, meLinkedBody.User.ID)
	}

	// Expired OAuth state must be rejected.
	expHandler := a.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.session.Put(r.Context(), sessionKeyOAuthState, "expired-state")
		a.session.Put(r.Context(), sessionKeyOAuthVerifier, "dummy-verifier")
		a.session.Put(r.Context(), sessionKeyOAuthExp, strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10))
		w.WriteHeader(http.StatusOK)
	}))
	seedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/seed" {
			expHandler.ServeHTTP(w, r)
			return
		}
		a.Middleware(http.StripPrefix("/auth", a.Handler())).ServeHTTP(w, r)
	}))
	t.Cleanup(seedSrv.Close)

	expClient := newCookieClient(t)
	seedResp, _ := expClient.Get(seedSrv.URL + "/seed")
	seedResp.Body.Close()
	expCB, _ := expClient.Get(seedSrv.URL + "/auth/google/callback?code=valid-code&state=expired-state")
	expCB.Body.Close()
	if expCB.Header.Get("Location") != "/login?err=oauth" {
		t.Fatalf("expected expired state to redirect to error page, got %q", expCB.Header.Get("Location"))
	}

	if len(loginEvs) < 2 {
		t.Fatalf("expected google login events, got %d", len(loginEvs))
	}
}

func TestNewFromEnvPartialGoogleAndPasswordPolicy(t *testing.T) {
	t.Run("partial google fails fast", func(t *testing.T) {
		t.Setenv("AUTH_GOOGLE_CLIENT_ID", "only-id")
		t.Setenv("AUTH_GOOGLE_CLIENT_SECRET", "")
		t.Setenv("AUTH_GOOGLE_REDIRECT_URL", "")

		if _, err := NewFromEnv(nil, withTestRepo(newMemoryRepo()), WithSessionStore(memstore.New())); err == nil {
			t.Fatal("expected configuration error when Google env vars are partially set")
		}
	})

	t.Run("password policy from env", func(t *testing.T) {
		t.Setenv("AUTH_PASSWORD_MIN_LENGTH", "14")
		t.Setenv("AUTH_PASSWORD_REQUIRE_UPPER", "true")
		t.Setenv("AUTH_PASSWORD_REQUIRE_DIGIT", "true")
		t.Setenv("AUTH_PASSWORD_REQUIRE_SYMBOL", "true")

		a, err := NewFromEnv(nil, withTestRepo(newMemoryRepo()), WithSessionStore(memstore.New()))
		if err != nil {
			t.Fatalf("NewFromEnv failed: %v", err)
		}
		defer a.Close()

		ctx := context.Background()
		if _, err := a.Register(ctx, RegisterInput{Email: "a@example.com", Password: "ShortPass123!"}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected 13-char password to fail min length 14, got %v", err)
		}
		if _, err := a.Register(ctx, RegisterInput{Email: "a@example.com", Password: "LongEnough123!"}); err != nil {
			t.Fatalf("expected valid 14-char complex password to pass, got %v", err)
		}
	})

	t.Run("invalid password env fails fast", func(t *testing.T) {
		t.Setenv("AUTH_PASSWORD_MIN_LENGTH", "not-a-number")
		if _, err := NewFromEnv(nil, withTestRepo(newMemoryRepo()), WithSessionStore(memstore.New())); err == nil {
			t.Fatal("expected invalid AUTH_PASSWORD_MIN_LENGTH to fail fast")
		}
	})
}

func TestArgon2SemaphoreRespectsContextAndCapsLoginPassword(t *testing.T) {
	a, _, _ := newTestApp(t)

	// Fill semaphore slots and verify canceled context fails immediately instead of blocking.
	for i := 0; i < cap(a.argon2Sem); i++ {
		a.argon2Sem <- struct{}{}
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.hashPassword(canceledCtx, "validpassword12"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled when semaphore is saturated, got %v", err)
	}
	for i := 0; i < cap(a.argon2Sem); i++ {
		<-a.argon2Sem
	}

	// Overly long password on Authenticate must be rejected without erroring.
	if _, err := a.Authenticate(context.Background(), "nobody@example.com", strings.Repeat("x", maxAuthPasswordBytes+1)); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for oversized login password, got %v", err)
	}
}
