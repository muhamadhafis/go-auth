package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/oauth2"
)

const (
	defaultGoogleUserInfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
	oauthStateTTL            = 10 * time.Minute
)

type googleUserInfo struct {
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
	Picture       string `json:"picture"`
}

func (a *Auth) handleGoogleLogin(w http.ResponseWriter, r *http.Request) {
	if !a.GoogleEnabled() {
		a.handleError(w, r, ErrGoogleDisabled)
		return
	}

	state, err := generateRandomState()
	if err != nil {
		a.logger.Error("generate oauth state failed", "err", err)
		a.handleError(w, r, err)
		return
	}

	verifier := oauth2.GenerateVerifier()

	a.session.Put(r.Context(), sessionKeyOAuthState, state)
	a.session.Put(r.Context(), sessionKeyOAuthVerifier, verifier)
	a.session.Put(r.Context(), sessionKeyOAuthExp, strconv.FormatInt(time.Now().Add(oauthStateTTL).Unix(), 10))

	authURL := a.oauthGoogle.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (a *Auth) handleGoogleCallback(w http.ResponseWriter, r *http.Request) {
	if !a.GoogleEnabled() {
		a.handleError(w, r, ErrGoogleDisabled)
		return
	}

	gotState := r.URL.Query().Get("state")
	expectedState := a.session.GetString(r.Context(), sessionKeyOAuthState)

	if oauthErr := r.URL.Query().Get("error"); oauthErr != "" {
		if expectedState != "" && subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) == 1 {
			a.session.PopString(r.Context(), sessionKeyOAuthState)
			a.session.PopString(r.Context(), sessionKeyOAuthVerifier)
			a.session.PopString(r.Context(), sessionKeyOAuthExp)
		}
		a.logger.Warn("google oauth returned error", "oauth_error", oauthErr)
		http.Redirect(w, r, a.cfg.errorRedirect, http.StatusFound)
		return
	}

	expectedState = a.session.PopString(r.Context(), sessionKeyOAuthState)
	verifier := a.session.PopString(r.Context(), sessionKeyOAuthVerifier)
	expRaw := a.session.PopString(r.Context(), sessionKeyOAuthExp)
	exp, expErr := strconv.ParseInt(expRaw, 10, 64)

	code := r.URL.Query().Get("code")
	if expectedState == "" || verifier == "" || code == "" || expErr != nil || time.Now().Unix() > exp ||
		subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1 {
		a.logger.Warn("google oauth state validation failed", "err", ErrOAuthStateMismatch)
		http.Redirect(w, r, a.cfg.errorRedirect, http.StatusFound)
		return
	}

	httpClient := a.googleHTTPClient()
	oauthCtx := context.WithValue(r.Context(), oauth2.HTTPClient, httpClient)

	tok, err := a.oauthGoogle.Exchange(oauthCtx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		a.logger.Error("google oauth token exchange failed", "err", err)
		http.Redirect(w, r, a.cfg.errorRedirect, http.StatusFound)
		return
	}

	info, err := a.fetchGoogleUserInfo(oauthCtx, tok)
	if err != nil {
		a.logger.Error("google oauth userinfo fetch failed", "err", err)
		http.Redirect(w, r, a.cfg.errorRedirect, http.StatusFound)
		return
	}

	if !info.EmailVerified {
		a.logger.Warn("google oauth rejected unverified email", "err", ErrEmailNotVerified)
		http.Redirect(w, r, a.cfg.errorRedirect, http.StatusFound)
		return
	}

	email, err := normalizeEmail(info.Email)
	if err != nil || info.Sub == "" {
		a.logger.Error("google oauth returned incomplete profile")
		http.Redirect(w, r, a.cfg.errorRedirect, http.StatusFound)
		return
	}

	rec, created, err := a.repo.FindOrCreateOAuthUser(r.Context(), ProviderGoogle, info.Sub, email, a.cfg.defaultRole)
	if err != nil {
		if errors.Is(err, ErrAccountLinkBlocked) {
			a.logger.Warn("google oauth blocked linking to unverified local account", "err", err)
		} else {
			a.logger.Error("google oauth user persistence failed", "err", err)
		}
		http.Redirect(w, r, a.cfg.errorRedirect, http.StatusFound)
		return
	}

	user := rec.toUser()
	ev := AuthEvent{
		User:     user,
		Provider: ProviderGoogle,
		Profile: &OAuthProfile{
			Name:      info.Name,
			AvatarURL: info.Picture,
		},
	}

	if created && a.cfg.onRegister != nil {
		if err := a.cfg.onRegister(r.Context(), ev); err != nil {
			a.logger.Error("onRegister hook failed after google signup", "user_id", user.ID, "err", err)
			http.Redirect(w, r, a.cfg.errorRedirect, http.StatusFound)
			return
		}
	}

	if err := a.loginSessionWithVersion(r.Context(), rec.ID, rec.SessionVersion); err != nil {
		a.logger.Error("google oauth session creation failed", "user_id", user.ID, "err", err)
		http.Redirect(w, r, a.cfg.errorRedirect, http.StatusFound)
		return
	}

	if a.cfg.onLogin != nil {
		if err := a.cfg.onLogin(r.Context(), ev); err != nil {
			a.logger.Error("onLogin hook failed after google login", "user_id", user.ID, "err", err)
		}
	}

	http.Redirect(w, r, a.cfg.successRedirect, http.StatusFound)
}

func (a *Auth) fetchGoogleUserInfo(ctx context.Context, tok *oauth2.Token) (*googleUserInfo, error) {
	client := a.oauthGoogle.Client(ctx, tok)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.googleUserInfoURL, nil)
	if err != nil {
		return nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("auth: google userinfo returned status %d", resp.StatusCode)
	}

	body := io.LimitReader(resp.Body, maxJSONBodyBytes)
	var info googleUserInfo
	if err := json.NewDecoder(body).Decode(&info); err != nil {
		return nil, fmt.Errorf("auth: decode google userinfo: %w", err)
	}
	if info.Sub == "" || info.Email == "" {
		return nil, errors.New("auth: google userinfo missing sub or email")
	}
	return &info, nil
}

func (a *Auth) googleHTTPClient() *http.Client {
	if a.cfg.googleHTTPClient != nil {
		return a.cfg.googleHTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func generateRandomState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
