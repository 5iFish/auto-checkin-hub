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
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

// OAuthEndpoints 仅用于显式配置可信 IdP 或本地协议测试，绝不信任站点提供的 Cookie 目标域。
type OAuthEndpoint struct{ AuthorizeURL string }

func (p *Provider) oauthLogin(ctx context.Context, session provider.Session) (provider.Credentials, int64, error) {
	channel := strings.ToLower(strings.TrimSpace(session.Account.Config.OAuthProvider))
	if channel != "github" && channel != "linuxdo" {
		return nil, 0, errors.New("OAuth provider must be github or linuxdo")
	}
	callbackPath := "/api/v1/auth/oauth/" + channel + "/callback"
	solutionContext := ctx
	ctx = siteChallengeContext(ctx, session)
	savedState := ""
	if session.Runtime != nil {
		savedState = session.Runtime.OAuthState
	}
	if solution, ok := provider.ChallengeFromContext(solutionContext); ok && solution.Code != "" && savedState != "" {
		return p.oauthCallback(ctx, session, channel, callbackPath, solution.Code, savedState)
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
		return nil, 0, err
	}
	authorizeURL, state := "", ""
	if response != nil && response.StatusCode/100 == 3 {
		if location, parseErr := response.Location(); parseErr == nil {
			authorizeURL = location.String()
		}
	} else if err != nil {
		return nil, 0, err
	} else {
		wire := decodeMap(data)
		authorizeURL = valueString(lookup(wire, "authorize_url", "authorization_url", "auth_url", "url", "redirect_url"))
		state = valueString(lookup(wire, "state", "oauth_state", "flow_token"))
	}
	if authorizeURL == "" {
		return nil, 0, oauthChallenge(session, channel, session.Account.BaseURL+path, state, callbackPath)
	}
	target, parseErr := url.Parse(authorizeURL)
	if parseErr != nil {
		return nil, 0, errors.New("invalid OAuth authorization URL")
	}
	if state == "" {
		state = target.Query().Get("state")
	}
	if state == "" {
		return nil, 0, oauthChallenge(session, channel, session.Account.BaseURL+path, "", callbackPath)
	}
	if session.Runtime != nil {
		session.Runtime.OAuthState = state
	}
	trusted, parseErr := url.Parse(p.oauthEndpoint(channel))
	if parseErr != nil || !sameOrigin(target, trusted) || target.User != nil {
		return nil, 0, oauthChallenge(session, channel, session.Account.BaseURL+path, state, callbackPath)
	}
	cookie := credentialsValue(session, "oauth_cookie")
	if cookie == "" {
		return nil, 0, oauthChallenge(session, channel, target.String(), state, callbackPath)
	}
	jar, _ := cookiejar.New(nil)
	initialCookies := (&http.Request{Header: http.Header{"Cookie": []string{cookie}}}).Cookies()
	for _, ck := range initialCookies {
		ck.Path = "/"
	}
	jar.SetCookies(trusted, initialCookies)
	challengeOrigin := ""
	if session.Runtime != nil {
		challengeOrigin = session.Runtime.ChallengeOrigin
	}
	if origin, parseErr := url.Parse(challengeOrigin); parseErr == nil && sameOrigin(origin, trusted) {
		if solution, ok := provider.ChallengeFromContext(solutionContext); ok {
			// 兼容未提供带域 Cookie 的旧 Solver；OAuth code 模式的 Cookies 属于目标站。
			if len(solution.CookieJar) == 0 && solution.Code == "" {
				for name, value := range solution.Cookies {
					ck := &http.Cookie{Name: name, Value: value, Path: "/"}
					if ck.Valid() == nil {
						jar.SetCookies(trusted, []*http.Cookie{ck})
					}
				}
			}
			for _, item := range solution.CookieJar {
				if !challengeCookieMatches(item, trusted) {
					continue
				}
				ck := &http.Cookie{Name: item.Name, Value: item.Value, Domain: item.Domain, Path: item.Path, Secure: item.Secure, HttpOnly: item.HTTPOnly, Expires: item.Expires}
				if ck.Path == "" {
					ck.Path = "/"
				}
				if ck.Valid() == nil {
					jar.SetCookies(trusted, []*http.Cookie{ck})
				}
			}
		}
	}
	rawClient := *p.client.http
	rawClient.Jar = jar
	client := provider.ApplyProxyTransport(ctx, &rawClient)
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
			return nil, 0, errors.New("invalid OAuth redirect")
		}
		req.Header.Set("Accept", "text/html,application/json")
		req.Header.Set("User-Agent", "AutoCheckinHub/3.0")
		// 仅给挑战所属的 IdP 应用求解结果，不跨域转发站点的会话 Cookie。
		if origin, parseErr := url.Parse(challengeOrigin); parseErr == nil && sameOrigin(origin, trusted) {
			if solution, ok := provider.ChallengeFromContext(solutionContext); ok {
				solution.Cookies = nil
				provider.ApplyChallengeHeaders(provider.ContextWithChallenge(ctx, solution), req.Header)
			}
		}
		response, requestErr = client.Do(req)
		if requestErr != nil {
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			return nil, 0, errors.New("OAuth provider request failed")
		}
		page, readErr := io.ReadAll(io.LimitReader(response.Body, responseLimit+1))
		_ = response.Body.Close()
		if readErr != nil || len(page) > responseLimit {
			return nil, 0, errors.New("invalid OAuth provider response")
		}
		if isChallengeResponse(response, page) {
			challenge := oauthChallenge(session, channel, target.String(), state, callbackPath)
			challenge.Challenge.Type = challengeKind(string(page))
			if challenge.Challenge.Type == provider.ChallengeUnknown {
				challenge.Challenge.Type = provider.ChallengeWAF
			}
			return nil, 0, challenge
		}
		if response.StatusCode/100 != 3 {
			return nil, 0, oauthChallenge(session, channel, target.String(), state, callbackPath)
		}
		next, locationErr := response.Location()
		if locationErr != nil {
			return nil, 0, oauthChallenge(session, channel, target.String(), state, callbackPath)
		}
		base, _ := url.Parse(session.Account.BaseURL)
		if sameOrigin(next, base) {
			if next.Query().Get("state") != state || next.Query().Get("code") == "" {
				return nil, 0, oauthChallenge(session, channel, session.Account.BaseURL+callbackPath, state, callbackPath)
			}
			return p.oauthCallback(ctx, session, channel, callbackPath, next.Query().Get("code"), state)
		}
		if !sameOrigin(next, trusted) || next.User != nil {
			return nil, 0, oauthChallenge(session, channel, target.String(), state, callbackPath)
		}
		target = next
	}
	return nil, 0, oauthChallenge(session, channel, target.String(), state, callbackPath)
}

func (p *Provider) oauthCallback(ctx context.Context, session provider.Session, channel, path, code, state string) (provider.Credentials, int64, error) {
	if code == "" || state == "" {
		return nil, 0, errors.New("OAuth callback requires code and state")
	}
	if solution, ok := provider.ChallengeFromContext(ctx); ok && session.Runtime != nil {
		base, _ := url.Parse(session.Account.BaseURL)
		for _, item := range solution.CookieJar {
			if challengeCookieMatches(item, base) {
				session.Runtime.OAuthSiteCookie = mergeOAuthCookieHeader(session.Runtime.OAuthSiteCookie, item.Name, item.Value)
			}
		}
		for name, value := range solution.Cookies {
			if name != "" && value != "" {
				session.Runtime.OAuthSiteCookie = mergeOAuthCookieHeader(session.Runtime.OAuthSiteCookie, name, value)
			}
		}
	}
	cookie := ""
	if session.Runtime != nil {
		cookie = session.Runtime.OAuthSiteCookie
	}
	query := url.Values{"code": []string{code}, "state": []string{state}}
	data, response, err := p.client.request(ctx, session.Account.BaseURL, http.MethodGet, path+"?"+query.Encode(), "", cookie, nil)
	if err != nil && unsupportedStatus(statusCode(err, response)) {
		data, response, err = p.client.request(ctx, session.Account.BaseURL, http.MethodPost, path, "", cookie, map[string]string{"code": code, "state": state})
	}
	if response != nil {
		saveSiteOAuthCookies(session, response)
	}
	if isChallengeError(err) {
		return nil, 0, err
	}
	if response != nil && response.StatusCode/100 == 3 {
		location, parseErr := response.Location()
		base, _ := url.Parse(session.Account.BaseURL)
		if parseErr == nil && sameOrigin(location, base) {
			fragment, _ := url.ParseQuery(location.Fragment)
			if fragment.Get("access_token") != "" {
				raw, _ := json.Marshal(map[string]string{"access_token": fragment.Get("access_token"), "refresh_token": fragment.Get("refresh_token"), "expires_in": fragment.Get("expires_in")})
				bundle, expiresAt, bundleErr := sessionBundle(raw, response)
				if bundleErr == nil && session.Runtime != nil {
					session.Runtime.OAuthState = ""
				}
				return bundle, expiresAt, bundleErr
			}
			location.Fragment, location.RawQuery = "", ""
			return nil, 0, oauthChallenge(session, channel, location.String(), state, path)
		}
		return nil, 0, oauthChallenge(session, channel, session.Account.BaseURL+path, state, path)
	}
	if err != nil {
		return nil, 0, err
	}
	bundle, expiresAt, err := sessionBundle(data, response)
	if err != nil {
		return nil, 0, oauthChallenge(session, channel, session.Account.BaseURL+path, state, path)
	}
	if session.Runtime != nil {
		session.Runtime.OAuthState = ""
	}
	return bundle, expiresAt, nil
}

func saveSiteOAuthCookies(session provider.Session, response *http.Response) {
	if session.Runtime == nil {
		return
	}
	cookies := map[string]string{}
	stored := (&http.Request{Header: http.Header{"Cookie": []string{session.Runtime.OAuthSiteCookie}}}).Cookies()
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
	session.Runtime.OAuthSiteCookie = strings.Join(parts, "; ")
}

func oauthChallenge(session provider.Session, channel, target, state, callbackPath string) *ChallengeError {
	challenge := newChallenge(target, provider.ChallengeOAuth, nil, "OAuth authorization requires browser confirmation")
	challenge.Challenge.Metadata = map[string]string{"action": "oauth", "provider": channel, "base_url": session.Account.BaseURL, "state": state, "callback_url": strings.TrimRight(session.Account.BaseURL, "/") + callbackPath}
	if parsed, err := url.Parse(target); err == nil && session.Runtime != nil {
		session.Runtime.ChallengeOrigin = parsed.Scheme + "://" + parsed.Host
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
	if session.Runtime != nil && session.Runtime.ChallengeOrigin != "" {
		challengeURL, _ := url.Parse(session.Runtime.ChallengeOrigin)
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

func challengeCookieMatches(cookie provider.ChallengeCookie, target *url.URL) bool {
	if target == nil || cookie.Name == "" || cookie.Value == "" || cookie.Secure && target.Scheme != "https" || !cookie.Expires.IsZero() && !cookie.Expires.After(time.Now()) {
		return false
	}
	domain := strings.TrimPrefix(strings.ToLower(cookie.Domain), ".")
	host := strings.ToLower(target.Hostname())
	return domain != "" && (host == domain || strings.HasSuffix(host, "."+domain))
}

func mergeOAuthCookieHeader(raw, name, value string) string {
	values := map[string]string{}
	for _, cookie := range (&http.Request{Header: http.Header{"Cookie": []string{raw}}}).Cookies() {
		values[cookie.Name] = cookie.Value
	}
	if name != "" && value != "" {
		values[name] = value
	}
	parts := make([]string, 0, len(values))
	for key, item := range values {
		parts = append(parts, key+"="+item)
	}
	return strings.Join(parts, "; ")
}
