package newapi

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

// An OAuth state cookie is not a login session. Keep the verified site cookie
// separate from both the browser hand-off and the identity provider's jar.
type oauthSession struct {
	AccountID int64
	BaseURL   string
	Provider  string
	UserID    string
	Username  string
	Cookie    string
	Expires   time.Time
}

type oauthLoginOutcome struct {
	secrets        provider.Credentials
	oauthSession   json.RawMessage
	upstreamUserID string
	clearOAuthFlow bool
}

func (s oauthSession) matches(session provider.Session) bool {
	base, err := NormalizeBaseURL(session.Account.BaseURL)
	return err == nil && s.BaseURL == base && s.AccountID == session.Account.ID &&
		s.Provider == strings.ToLower(strings.TrimSpace(session.Account.Config.OAuthProvider)) &&
		s.UserID != "" && s.UserID == session.EffectiveUserID()
}

func usesOAuthCookie(session provider.Session) bool {
	return session.Account.AuthMode == "oauth" && credential(session, "access_token") == ""
}

func savedOAuthSession(session provider.Session) (oauthSession, bool) {
	if !usesOAuthCookie(session) || session.Runtime == nil || len(session.Runtime.OAuthSession) == 0 {
		return oauthSession{}, false
	}
	var saved oauthSession
	if json.Unmarshal(session.Runtime.OAuthSession, &saved) != nil || !saved.matches(session) {
		return oauthSession{}, false
	}
	if saved.Cookie == "" || saved.Username == "" || (!saved.Expires.IsZero() && !time.Now().Before(saved.Expires)) {
		return oauthSession{}, false
	}
	return saved, true
}

func withoutOAuthSolution(ctx context.Context) context.Context {
	if solution, _ := provider.ChallengeFromContext(ctx); solution.Code != "" {
		return provider.ContextWithChallenge(ctx, provider.ChallengeSolution{})
	}
	return ctx
}

// Some NewAPI forks return the user itself and Set-Cookie: session instead
// of an access token. Only the callback may supply the new site session.
func oauthCookieBundle(session provider.Session, data json.RawMessage, res *http.Response) (json.RawMessage, string, error) {
	var user struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
	}
	if json.Unmarshal(data, &user) != nil || user.ID <= 0 || strings.TrimSpace(user.Username) == "" {
		return nil, "", errors.New("invalid NewAPI OAuth identity")
	}
	id := strconv.FormatInt(user.ID, 10)
	base, err := NormalizeBaseURL(session.Account.BaseURL)
	if err != nil {
		return nil, "", err
	}
	u, _ := url.Parse(base + "/api/user/self")
	// Persist only a root-scoped session usable on this site's API. A fresh jar
	// enforces domain, Secure and deletion rules without inheriting state cookies.
	jar, _ := cookiejar.New(nil)
	var expires time.Time
	seen := false
	for _, c := range res.Cookies() {
		if c.Name != "session" || c.Path != "/" {
			continue
		}
		if seen {
			return nil, "", errors.New("ambiguous NewAPI OAuth site session")
		}
		seen = true
		jar.SetCookies(u, []*http.Cookie{c})
		expires = c.Expires
		if c.MaxAge > 0 {
			expires = time.Now().Add(time.Duration(c.MaxAge) * time.Second)
		}
	}
	cookies := jar.Cookies(u)
	if len(cookies) != 1 || cookies[0].Value == "" {
		return nil, "", errors.New("NewAPI OAuth callback missing site session")
	}
	saved := oauthSession{
		AccountID: session.Account.ID, BaseURL: base, Provider: strings.ToLower(strings.TrimSpace(session.Account.Config.OAuthProvider)),
		UserID: id, Username: user.Username, Cookie: cookies[0].String(), Expires: expires,
	}
	encoded, err := json.Marshal(saved)
	if err != nil {
		return nil, "", errors.New("invalid NewAPI site session")
	}
	return encoded, id, nil
}

func applyOAuthOutcome(session provider.Session, outcome oauthLoginOutcome) {
	mergeCredentials(session.Credentials, outcome.secrets)
	if session.Runtime == nil {
		return
	}
	if len(outcome.oauthSession) > 0 {
		session.Runtime.OAuthSession = append(json.RawMessage(nil), outcome.oauthSession...)
	}
	if outcome.upstreamUserID != "" {
		session.Runtime.UpstreamUserID = outcome.upstreamUserID
	}
	if outcome.clearOAuthFlow {
		session.Runtime.OAuthState = ""
		session.Runtime.OAuthSiteCookie = ""
	}
}

// Do not publish the candidate credentials or runtime state to the CAS snapshot
// until /self independently confirms the identity. Even failed operations flush snapshots.
func (p *Provider) oauthProfile(ctx context.Context, session provider.Session) (wireUser, error) {
	outcome, err := p.oauthLogin(ctx, session)
	if err != nil {
		return wireUser{}, err
	}
	if expected := session.EffectiveUserID(); expected != "" && outcome.upstreamUserID != "" && outcome.upstreamUserID != expected {
		return wireUser{}, errors.New("New-Api-User identity mismatch")
	}
	trial := session
	trial.Credentials = maps.Clone(session.Credentials)
	var trialRuntime provider.AccountRuntimeState
	if session.Runtime != nil {
		trialRuntime = session.Runtime.Clone()
	}
	trial.Runtime = &trialRuntime
	applyOAuthOutcome(trial, outcome)
	// The browser solution transports the state for the exchange only.
	user, err := p.readSelf(withoutOAuthSolution(ctx), trial)
	if err != nil {
		return wireUser{}, err
	}
	applyOAuthOutcome(session, outcome)
	return user, nil
}
