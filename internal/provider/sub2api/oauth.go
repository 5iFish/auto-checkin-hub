package sub2api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

// OAuthEndpoints 仅用于显式配置可信 IdP 或本地协议测试，绝不信任站点提供的 Cookie 目标域。
type OAuthEndpoint struct{ AuthorizeURL string }

func (p *Provider) oauthLogin(ctx context.Context, session provider.Session) (provider.Credentials, error) {
	channel := strings.ToLower(credentialsValue(session, "oauth_provider"))
	if channel != "github" && channel != "linuxdo" {
		return nil, errors.New("OAuth provider must be github or linuxdo")
	}
	callbackPath := "/api/v1/auth/oauth/" + channel + "/callback"
	solutionContext := ctx
	ctx = siteChallengeContext(ctx, session)
	if solution, ok := provider.ChallengeFromContext(solutionContext); ok && solution.Code != "" && credentialsValue(session, "oauth_state") != "" {
		return p.oauthCallback(ctx, session, channel, callbackPath, solution.Code, credentialsValue(session, "oauth_state"))
	}
	body := map[string]string{}
	addChallengeToken(ctx, body)
	path := "/api/v1/auth/oauth/" + channel + "/start"
	data, response, err := p.client.request(ctx, session.Account.BaseURL, http.MethodPost, path, "", credentialsValue(session, "cookie"), body)
	if err != nil && unsupportedStatus(statusCode(err, response)) {
		data, response, err = p.client.request(ctx, session.Account.BaseURL, http.MethodGet, path, "", credentialsValue(session, "cookie"), nil)
	}
	if response != nil {
		saveSiteOAuthCookies(session, response)
	}
	if isChallengeError(err) {
		return nil, err
	}
	authorizeURL, state := "", ""
	if response != nil && response.StatusCode/100 == 3 {
		if location, parseErr := response.Location(); parseErr == nil {
			authorizeURL = location.String()
		}
	} else if err != nil {
		return nil, err
	} else {
		wire := decodeMap(data)
		authorizeURL = valueString(lookup(wire, "authorize_url", "authorization_url", "auth_url", "url", "redirect_url"))
		state = valueString(lookup(wire, "state", "oauth_state", "flow_token"))
	}
	if authorizeURL == "" {
		return nil, oauthChallenge(session, channel, session.Account.BaseURL+path, state)
	}
	target, parseErr := url.Parse(authorizeURL)
	if parseErr != nil {
		return nil, errors.New("invalid OAuth authorization URL")
	}
	if state == "" {
		state = target.Query().Get("state")
	}
	if state == "" {
		return nil, oauthChallenge(session, channel, session.Account.BaseURL+path, "")
	}
	session.Credentials["oauth_state"] = []byte(state)
	trusted, parseErr := url.Parse(p.oauthEndpoint(channel))
	if parseErr != nil || !sameOrigin(target, trusted) || target.User != nil {
		return nil, oauthChallenge(session, channel, session.Account.BaseURL+path, state)
	}
	cookie := credentialsValue(session, "oauth_cookie")
	if cookie == "" {
		return nil, oauthChallenge(session, channel, target.String(), state)
	}
	jar, _ := cookiejar.New(nil)
	initialCookies := (&http.Request{Header: http.Header{"Cookie": []string{cookie}}}).Cookies()
	for _, ck := range initialCookies {
		ck.Path = "/"
	}
	jar.SetCookies(trusted, initialCookies)
	if origin, parseErr := url.Parse(credentialsValue(session, "challenge_origin")); parseErr == nil && sameOrigin(origin, trusted) {
		if solution, ok := provider.ChallengeFromContext(solutionContext); ok {
			for name, value := range solution.Cookies {
				ck := &http.Cookie{Name: name, Value: value, Path: "/"}
				if ck.Valid() == nil {
					jar.SetCookies(trusted, []*http.Cookie{ck})
				}
			}
		}
	}
	client := *p.client.http
	client.Jar = jar
	defer func() {
		parts := []string{}
		for _, ck := range jar.Cookies(trusted) {
			parts = append(parts, ck.Name+"="+ck.Value)
		}
		session.Credentials["oauth_cookie"] = []byte(strings.Join(parts, "; "))
	}()
	for hop := 0; hop < 6; hop++ {
		req, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if requestErr != nil {
			return nil, errors.New("invalid OAuth redirect")
		}
		req.Header.Set("Accept", "text/html,application/json")
		req.Header.Set("User-Agent", "AutoCheckinHub/3.0")
		// 仅给挑战所属的 IdP 应用求解结果，不跨域转发站点的会话 Cookie。
		if origin, parseErr := url.Parse(credentialsValue(session, "challenge_origin")); parseErr == nil && sameOrigin(origin, trusted) {
			if solution, ok := provider.ChallengeFromContext(solutionContext); ok {
				solution.Cookies = nil
				provider.ApplyChallengeHeaders(provider.ContextWithChallenge(ctx, solution), req.Header)
			}
		}
		response, requestErr = client.Do(req)
		if requestErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errors.New("OAuth provider request failed")
		}
		page, readErr := io.ReadAll(io.LimitReader(response.Body, responseLimit+1))
		_ = response.Body.Close()
		if readErr != nil || len(page) > responseLimit {
			return nil, errors.New("invalid OAuth provider response")
		}
		if isChallengeResponse(response, page) {
			challenge := oauthChallenge(session, channel, target.String(), state)
			challenge.Challenge.Type = challengeKind(string(page))
			if challenge.Challenge.Type == provider.ChallengeUnknown {
				challenge.Challenge.Type = provider.ChallengeWAF
			}
			return nil, challenge
		}
		if response.StatusCode/100 != 3 {
			return nil, oauthChallenge(session, channel, target.String(), state)
		}
		next, locationErr := response.Location()
		if locationErr != nil {
			return nil, oauthChallenge(session, channel, target.String(), state)
		}
		base, _ := url.Parse(session.Account.BaseURL)
		if sameOrigin(next, base) {
			if next.Query().Get("state") != state || next.Query().Get("code") == "" {
				return nil, oauthChallenge(session, channel, session.Account.BaseURL+callbackPath, state)
			}
			return p.oauthCallback(ctx, session, channel, callbackPath, next.Query().Get("code"), state)
		}
		if !sameOrigin(next, trusted) || next.User != nil {
			return nil, oauthChallenge(session, channel, target.String(), state)
		}
		target = next
	}
	return nil, oauthChallenge(session, channel, target.String(), state)
}

func (p *Provider) oauthCallback(ctx context.Context, session provider.Session, channel, path, code, state string) (provider.Credentials, error) {
	if code == "" || state == "" {
		return nil, errors.New("OAuth callback requires code and state")
	}
	cookie := credentialsValue(session, "oauth_site_cookie")
	query := url.Values{"code": []string{code}, "state": []string{state}}
	data, response, err := p.client.request(ctx, session.Account.BaseURL, http.MethodGet, path+"?"+query.Encode(), "", cookie, nil)
	if err != nil && unsupportedStatus(statusCode(err, response)) {
		data, response, err = p.client.request(ctx, session.Account.BaseURL, http.MethodPost, path, "", cookie, map[string]string{"code": code, "state": state})
	}
	if response != nil {
		saveSiteOAuthCookies(session, response)
	}
	if isChallengeError(err) {
		return nil, err
	}
	if response != nil && response.StatusCode/100 == 3 {
		location, parseErr := response.Location()
		base, _ := url.Parse(session.Account.BaseURL)
		if parseErr == nil && sameOrigin(location, base) {
			fragment, _ := url.ParseQuery(location.Fragment)
			if fragment.Get("access_token") != "" {
				raw, _ := json.Marshal(map[string]string{"access_token": fragment.Get("access_token"), "refresh_token": fragment.Get("refresh_token"), "expires_in": fragment.Get("expires_in")})
				return sessionBundle(raw, response)
			}
			location.Fragment, location.RawQuery = "", ""
			return nil, oauthChallenge(session, channel, location.String(), state)
		}
		return nil, oauthChallenge(session, channel, session.Account.BaseURL+path, state)
	}
	if err != nil {
		return nil, err
	}
	bundle, err := sessionBundle(data, response)
	if err != nil {
		return nil, oauthChallenge(session, channel, session.Account.BaseURL+path, state)
	}
	return bundle, nil
}

func saveSiteOAuthCookies(session provider.Session, response *http.Response) {
	cookies := map[string]string{}
	stored := (&http.Request{Header: http.Header{"Cookie": []string{credentialsValue(session, "oauth_site_cookie")}}}).Cookies()
	for _, ck := range stored {
		cookies[ck.Name] = ck.Value
	}
	for _, ck := range response.Cookies() {
		if ck.MaxAge < 0 {
			delete(cookies, ck.Name)
		} else {
			cookies[ck.Name] = ck.Value
		}
	}
	parts := []string{}
	for name, value := range cookies {
		parts = append(parts, name+"="+value)
	}
	session.Credentials["oauth_site_cookie"] = []byte(strings.Join(parts, "; "))
}

func oauthChallenge(session provider.Session, channel, target, state string) *ChallengeError {
	challenge := newChallenge(target, provider.ChallengeOAuth, nil, "OAuth authorization requires browser confirmation")
	challenge.Challenge.Metadata = map[string]string{"action": "oauth", "provider": channel, "base_url": session.Account.BaseURL, "state": state}
	if parsed, err := url.Parse(target); err == nil {
		session.Credentials["challenge_origin"] = []byte(parsed.Scheme + "://" + parsed.Host)
	}
	return challenge
}

func (p *Provider) oauthEndpoint(channel string) string {
	if endpoint, ok := p.OAuthEndpoints[channel]; ok {
		return endpoint.AuthorizeURL
	}
	if channel == "linuxdo" {
		return "https://connect.linux.do/oauth2/authorize"
	}
	return "https://github.com/login/oauth/authorize"
}
func siteChallengeContext(ctx context.Context, session provider.Session) context.Context {
	if origin := credentialsValue(session, "challenge_origin"); origin != "" {
		challengeURL, _ := url.Parse(origin)
		siteURL, _ := url.Parse(session.Account.BaseURL)
		if !sameOrigin(challengeURL, siteURL) {
			return provider.ContextWithChallenge(ctx, provider.ChallengeSolution{})
		}
	}
	return ctx
}

func sameOrigin(a, b *url.URL) bool {
	return a != nil && b != nil && strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host) && a.User == nil && b.User == nil
}
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
