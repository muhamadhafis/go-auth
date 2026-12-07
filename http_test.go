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

func (m *memoryRepo) CreateUser(_ context.Context, email string, username *string, passwordHash string) (*userRecord, error) {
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
		ID:           fmt.Sprintf("user-%d", m.seq),
		Username:     unameCopy,
		Email:        email,
		PasswordHash: &hashCopy,
		CreatedAt:    now,
		UpdatedAt:    now,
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

func (m *memoryRepo) SetPasswordHash(_ context.Context, userID, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, ok := m.users[userID]
	if !ok {
		return ErrUserNotFound
	}
	h := passwordHash
	u.PasswordHash = &h
	u.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *memoryRepo) FindOrCreateOAuthUser(_ context.Context, provider, providerUserID, email string) (*userRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := provider + ":" + providerUserID
	if uid, ok := m.oauth[key]; ok {
		return cloneRecord(m.users[uid]), false, nil
	}

	for _, u := range m.users {
		if strings.EqualFold(u.Email, email) {
			m.oauth[key] = u.ID
			return cloneRecord(u), false, nil
		}
	}

	m.seq++
	now := time.Now().UTC()
	rec := &userRecord{
		ID:        fmt.Sprintf("user-%d", m.seq),
		Email:     email,
		CreatedAt: now,
		UpdatedAt: now,
	}
	m.users[rec.ID] = rec
	m.oauth[key] = rec.ID
	return cloneRecord(rec), true, nil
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

func newTestApp(t *testing.T, opts ...Option) (*Auth, *httptest.Server, *http.Client) {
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

	srv := httptest.NewServer(a.Middleware(mux))
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New failed: %v", err)
	}
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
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

	resp := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"username": "Alice_01",
		"email":    "Alice@Example.com",
		"password": "password123",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on register, got %d", resp.StatusCode)
	}
	var regBody struct {
		User User `json:"user"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&regBody); err != nil {
		t.Fatalf("decode register response failed: %v", err)
	}
	if regBody.User.Email != "alice@example.com" || regBody.User.Username == nil || *regBody.User.Username != "Alice_01" || !regBody.User.HasPassword {
		t.Fatalf("unexpected registered user: %+v", regBody.User)
	}
	if len(registerEvents) != 1 || registerEvents[0].Provider != ProviderPassword {
		t.Fatalf("expected 1 password register hook event, got %+v", registerEvents)
	}

	dupEmail := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "ALICE@example.com",
		"password": "password123",
	})
	dupEmail.Body.Close()
	if dupEmail.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate email, got %d", dupEmail.StatusCode)
	}

	dupUsername := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"username": "alice_01",
		"email":    "other@example.com",
		"password": "password123",
	})
	dupUsername.Body.Close()
	if dupUsername.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate username, got %d", dupUsername.StatusCode)
	}

	badUsername := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"username": "not@allowed",
		"email":    "bad@example.com",
		"password": "password123",
	})
	badUsername.Body.Close()
	if badUsername.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on username containing @, got %d", badUsername.StatusCode)
	}

	noUname := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "nouser@example.com",
		"password": "password123",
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
		"password":   "password123",
	})
	loginUname.Body.Close()
	if loginUname.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login by username, got %d", loginUname.StatusCode)
	}

	loginEmail := postJSON(t, client, srv.URL+"/auth/login", map[string]string{
		"identifier": "ALICE@EXAMPLE.COM",
		"password":   "password123",
	})
	loginEmail.Body.Close()
	if loginEmail.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login by email, got %d", loginEmail.StatusCode)
	}

	wrongPw := postJSON(t, client, srv.URL+"/auth/login", map[string]string{
		"identifier": "alice_01",
		"password":   "wrongpassword",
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

func TestCSRFRejectsCrossSitePost(t *testing.T) {
	_, srv, _ := newTestApp(t)

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/auth/login", strings.NewReader(`{"identifier":"a","password":"b"}`))
	if err != nil {
		t.Fatalf("NewRequest failed: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site POST, got %d", resp.StatusCode)
	}
}

func TestHeadlessMaintenanceContextHelperAndCustomErrorHandler(t *testing.T) {
	customErrCalled := false
	a, _, _ := newTestApp(t,
		WithPasswordValidator(func(pw string) error {
			if len(pw) < 10 {
				return errors.New("min 10 chars")
			}
			return nil
		}),
		WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, err error) {
			customErrCalled = true
			writeJSON(w, http.StatusTeapot, map[string]string{"custom": err.Error()})
		}),
	)

	ctx := context.Background()
	if _, err := a.Register(ctx, RegisterInput{Email: "short@example.com", Password: "shortpw8"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput from custom validator, got %v", err)
	}

	user, err := a.Register(ctx, RegisterInput{Email: "dev@example.com", Password: "longpassword10"})
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	updated, err := a.SetUsername(ctx, user.ID, "dev_user")
	if err != nil || updated.Username == nil || *updated.Username != "dev_user" {
		t.Fatalf("SetUsername failed: user=%+v err=%v", updated, err)
	}

	if err := a.ChangePassword(ctx, user.ID, "wrong-current", "newpassword10"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong current password, got %v", err)
	}
	if err := a.ChangePassword(ctx, user.ID, "longpassword10", "newpassword10"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}
	if _, err := a.Authenticate(ctx, "dev_user", "newpassword10"); err != nil {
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

func TestGoogleOAuthPKCEFlowLinkingAndSecurity(t *testing.T) {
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

	_, srv, client := newTestApp(t,
		WithGoogle(GoogleConfig{
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			RedirectURL:  "http://localhost/auth/google/callback",
		}),
		withGoogleTestEndpoints(endpoint, googleMock.URL+"/userinfo", googleMock.Client()),
		WithSuccessRedirect("/dashboard"),
		WithErrorRedirect("/login?err=oauth"),
		WithOnRegister(func(_ context.Context, ev AuthEvent) error {
			registerEvs = append(registerEvs, ev)
			return nil
		}),
		WithOnLogin(func(_ context.Context, ev AuthEvent) error {
			loginEvs = append(loginEvs, ev)
			return nil
		}),
	)

	provResp, _ := client.Get(srv.URL + "/auth/providers")
	var providers map[string]bool
	_ = json.NewDecoder(provResp.Body).Decode(&providers)
	provResp.Body.Close()
	if !providers["google"] {
		t.Fatal("expected google provider to be enabled")
	}

	startResp, err := client.Get(srv.URL + "/auth/google/login")
	if err != nil {
		t.Fatalf("GET /auth/google/login failed: %v", err)
	}
	startResp.Body.Close()
	if startResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect to Google, got %d", startResp.StatusCode)
	}

	loc, err := url.Parse(startResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect location failed: %v", err)
	}
	state := loc.Query().Get("state")
	expectedChallenge = loc.Query().Get("code_challenge")
	if state == "" || expectedChallenge == "" || loc.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("missing PKCE/state params in auth URL: %s", loc.String())
	}

	cbResp, err := client.Get(srv.URL + "/auth/google/callback?code=valid-code&state=" + url.QueryEscape(state))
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

	meResp, err := client.Get(srv.URL + "/auth/me")
	if err != nil {
		t.Fatalf("GET /auth/me failed: %v", err)
	}
	var meBody struct {
		User User `json:"user"`
	}
	_ = json.NewDecoder(meResp.Body).Decode(&meBody)
	meResp.Body.Close()
	if meResp.StatusCode != http.StatusOK || meBody.User.Username != nil || meBody.User.HasPassword {
		t.Fatalf("expected Google-first user with nil username & HasPassword=false, got status=%d user=%+v", meResp.StatusCode, meBody.User)
	}

	pwLogin := postJSON(t, client, srv.URL+"/auth/login", map[string]string{
		"identifier": "guser@example.com",
		"password":   "anypassword",
	})
	pwLogin.Body.Close()
	if pwLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when password-logging into google-only user, got %d", pwLogin.StatusCode)
	}

	hijackReg := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"email":    "guser@example.com",
		"password": "attackerpassword",
	})
	hijackReg.Body.Close()
	if hijackReg.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 blocking register takeover of google email, got %d", hijackReg.StatusCode)
	}

	logoutResp := postJSON(t, client, srv.URL+"/auth/logout", map[string]any{})
	logoutResp.Body.Close()

	badStateStart, _ := client.Get(srv.URL + "/auth/google/login")
	badStateStart.Body.Close()
	badStateCB, _ := client.Get(srv.URL + "/auth/google/callback?code=valid-code&state=wrong-state")
	badStateCB.Body.Close()
	if badStateCB.Header.Get("Location") != "/login?err=oauth" {
		t.Fatalf("expected error redirect on state mismatch, got %q", badStateCB.Header.Get("Location"))
	}

	localReg := postJSON(t, client, srv.URL+"/auth/register", map[string]string{
		"username": "linked_local",
		"email":    "linked@example.com",
		"password": "localpassword123",
	})
	var localUser struct {
		User User `json:"user"`
	}
	_ = json.NewDecoder(localReg.Body).Decode(&localUser)
	localReg.Body.Close()
	logout2 := postJSON(t, client, srv.URL+"/auth/logout", map[string]any{})
	logout2.Body.Close()

	mockInfo = googleUserInfo{
		Sub:           "google-sub-unverified",
		Email:         "linked@example.com",
		EmailVerified: false,
		Name:          "Unverified",
	}
	unverStart, _ := client.Get(srv.URL + "/auth/google/login")
	unverLoc, _ := url.Parse(unverStart.Header.Get("Location"))
	unverStart.Body.Close()
	expectedChallenge = unverLoc.Query().Get("code_challenge")
	unverCB, _ := client.Get(srv.URL + "/auth/google/callback?code=valid-code&state=" + url.QueryEscape(unverLoc.Query().Get("state")))
	unverCB.Body.Close()
	if unverCB.Header.Get("Location") != "/login?err=oauth" {
		t.Fatalf("expected error redirect for unverified email, got %q", unverCB.Header.Get("Location"))
	}

	regCountBeforeLink := len(registerEvs)
	mockInfo.EmailVerified = true
	linkStart, _ := client.Get(srv.URL + "/auth/google/login")
	linkLoc, _ := url.Parse(linkStart.Header.Get("Location"))
	linkStart.Body.Close()
	expectedChallenge = linkLoc.Query().Get("code_challenge")
	linkCB, _ := client.Get(srv.URL + "/auth/google/callback?code=valid-code&state=" + url.QueryEscape(linkLoc.Query().Get("state")))
	linkCB.Body.Close()
	if linkCB.Header.Get("Location") != "/dashboard" {
		t.Fatalf("expected verified Google email to link cleanly, got %q", linkCB.Header.Get("Location"))
	}
	if len(registerEvs) != regCountBeforeLink {
		t.Fatal("expected OnRegister NOT to fire when linking to existing local user")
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
	if len(loginEvs) < 2 {
		t.Fatalf("expected google login events, got %d", len(loginEvs))
	}
}

func TestNewFromEnvPartialGoogleFailsFast(t *testing.T) {
	t.Setenv("AUTH_GOOGLE_CLIENT_ID", "only-id")
	t.Setenv("AUTH_GOOGLE_CLIENT_SECRET", "")
	t.Setenv("AUTH_GOOGLE_REDIRECT_URL", "")

	_, err := NewFromEnv(nil, withTestRepo(newMemoryRepo()), WithSessionStore(memstore.New()))
	if err == nil {
		t.Fatal("expected configuration error when Google env vars are partially set")
	}
}
