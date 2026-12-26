package sub2api

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
)

func (p *Provider) Refresh(ctx context.Context, session provider.Session) (provider.Credentials, error) {
	if refresh := credentialsValue(session, "refresh_token"); refresh != "" {
		data, response, err := p.client.request(ctx, session.Account.BaseURL, http.MethodPost, "/api/v1/auth/refresh", "", credentialsValue(session, "cookie"), map[string]string{"refresh_token": refresh})
		if err == nil {
			bundle, expiresAt, err := sessionBundle(data, response)
			if err == nil {
				applySessionBundle(session, bundle, expiresAt)
			}
			return bundle, err
		}
		if statusCode(err, response)/100 == 3 {
			return nil, loginChallenge(session, response, "Session refresh redirected; browser renewal required")
		}
		if isChallengeError(err) || !errors.Is(err, errUnsupportedResponse) && !unsupportedStatus(statusCode(err, response)) && statusCode(err, response) != http.StatusUnauthorized && statusCode(err, response) != http.StatusBadRequest {
			return nil, err
		}
		// Token-mode accounts must never silently fall back into incompatible OAuth or password login flows.
		if session.Account.AuthMode == "token" {
			return nil, fmt.Errorf("Sub2API refresh_token rejected or unsupported: %w", err)
		}
		// Legacy servers without a refresh endpoint or rejected refresh tokens
		// can renew only via credentials matching the account's auth_mode.
	}
	bundle, expiresAt, err := p.login(ctx, session)
	if err == nil {
		if _, ok := bundle["refresh_token"]; !ok {
			bundle["refresh_token"] = nil
		}
		applySessionBundle(session, bundle, expiresAt)
	}
	return bundle, err
}

func (p *Provider) login(ctx context.Context, session provider.Session) (provider.Credentials, int64, error) {
	switch session.Account.AuthMode {
	case "oauth":
		return p.oauthLogin(ctx, session)
	case "password":
		return p.passwordLogin(ctx, session)
	case "cookie":
		return nil, 0, loginChallenge(session, nil, "Saved cookie session expired; renew authentication in the browser")
	case "token":
		return nil, 0, errors.New("Sub2API access token expired and no valid refresh_token is available")
	default:
		// Legacy/untyped sessions without explicit AuthMode may renew via saved password only;
		// never implicitly enter OAuth when auth_mode != "oauth".
		if credentialsValue(session, "password") != "" {
			return p.passwordLogin(ctx, session)
		}
		return nil, 0, loginChallenge(session, nil, "Saved site session expired; renew authentication in the browser")
	}
}

func (p *Provider) passwordLogin(ctx context.Context, session provider.Session) (provider.Credentials, int64, error) {
	username := credentialsValue(session, "username")
	password := credentialsValue(session, "password")
	if username == "" || password == "" {
		return nil, 0, errors.New("username and password are required")
	}
	body := map[string]string{"username": username, "email": username, "password": password}
	addChallengeToken(ctx, body)
	data, response, err := p.client.request(ctx, session.Account.BaseURL, http.MethodPost, "/api/v1/auth/login", "", credentialsValue(session, "cookie"), body)
	if err != nil {
		var challenge *ChallengeError
		if errors.As(err, &challenge) {
			if challenge.Challenge.Metadata == nil {
				challenge.Challenge.Metadata = map[string]string{}
			}
			challenge.Challenge.Metadata["action"] = "login"
			return nil, 0, challenge
		}
		if statusCode(err, response)/100 == 3 || errors.Is(err, errUnsupportedResponse) && looksLikeHTML(data) {
			return nil, 0, loginChallenge(session, response, "Login requires browser verification")
		}
		return nil, 0, err
	}
	wire := decodeMap(data)
	if !requiresTwoFactor(wire) {
		return sessionBundle(data, response)
	}
	code := strings.TrimSpace(session.TOTPCode)
	if secret := credentialsValue(session, "totp_secret"); secret != "" {
		code, err = totpCode(secret, time.Now())
	}
	if solution, ok := provider.ChallengeFromContext(ctx); ok && solution.Code != "" {
		code = solution.Code
	}
	if err != nil {
		return nil, 0, err
	}
	if code == "" {
		challenge := newChallenge(siteLoginURL(session.Account.BaseURL), provider.ChallengeUnknown, response, "TOTP authentication required")
		challenge.Challenge.Metadata = map[string]string{"action": "totp", "account_id": strconv.FormatInt(session.Account.ID, 10)}
		return nil, 0, challenge
	}
	second := map[string]string{"totp_code": code, "code": code}
	for _, key := range []string{"temp_token", "challenge_id", "mfa_token", "two_factor_token"} {
		if value := valueString(wire[key]); value != "" {
			second[key] = value
		}
	}
	data, response, err = p.client.request(ctx, session.Account.BaseURL, http.MethodPost, "/api/v1/auth/login/2fa", "", credentialsValue(session, "cookie"), second)
	if err != nil {
		if status := statusCode(err, response); !isChallengeError(err) && (status == 400 || status == 401) {
			challenge := newChallenge(siteLoginURL(session.Account.BaseURL), provider.ChallengeUnknown, response, "TOTP authentication requires automatic renewal")
			challenge.Challenge.Metadata = map[string]string{"action": "totp"}
			return nil, 0, challenge
		}
		return nil, 0, err
	}
	return sessionBundle(data, response)
}

func loginChallenge(session provider.Session, response *http.Response, page string) *ChallengeError {
	challenge := newChallenge(siteLoginURL(session.Account.BaseURL), provider.ChallengeUnknown, response, page)
	challenge.Challenge.Metadata = map[string]string{
		"action":     "login",
		"account_id": strconv.FormatInt(session.Account.ID, 10),
		"base_url":   session.Account.BaseURL,
	}
	return challenge
}

func addChallengeToken(ctx context.Context, body map[string]string) {
	if solution, ok := provider.ChallengeFromContext(ctx); ok && solution.Token != "" {
		body["turnstile_token"] = solution.Token
	}
}

func requiresTwoFactor(object map[string]any) bool {
	return valueBool(lookup(object, "require_2fa", "requires_2fa", "two_factor_required", "totp_required", "mfa_required"))
}

func sessionBundle(data json.RawMessage, response *http.Response) (provider.Credentials, int64, error) {
	wire := decodeMap(data)
	access := valueString(lookup(wire, "access_token", "accessToken", "token", "jwt"))
	if access == "" {
		return nil, 0, errors.New("Sub2API authentication returned no access token")
	}
	result := provider.Credentials{"access_token": []byte(access)}
	if refresh := valueString(lookup(wire, "refresh_token", "refreshToken")); refresh != "" {
		result["refresh_token"] = []byte(refresh)
	}
	exp := valueInt64(lookup(wire, "access_expires_at", "expires_at"))
	if exp > 1e12 {
		exp /= 1000
	}
	if exp == 0 {
		if seconds := valueInt64(wire["expires_in"]); seconds > 0 {
			exp = time.Now().Unix() + seconds
		} else {
			exp = jwtExpiry(access)
		}
	}
	if response != nil {
		for _, cookie := range response.Cookies() {
			if cookie.MaxAge >= 0 && cookie.Name == "refresh_token" {
				result["refresh_token"] = []byte(cookie.Value)
			}
		}
	}
	return result, exp, nil
}

func applySessionBundle(session provider.Session, secrets provider.Credentials, expiresAt int64) {
	mergeCredentials(session.Credentials, secrets)
	if session.Runtime != nil {
		session.Runtime.AccessExpiresAt = expiresAt
	}
}

// JWT 的 exp 只用于提前刷新，不用于验证服务端身份或授权。
func jwtExpiry(token string) int64 {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0
	}
	return valueInt64(decodeMap(payload)["exp"])
}

func mergeCredentials(target, source provider.Credentials) {
	if target == nil {
		return
	}
	for key, value := range source {
		target[key] = append([]byte(nil), value...)
	}
}

// 适配器的最小 RFC 6238 实现；不依赖或修改 Phase 4 的 TOTP 包。
func totpCode(secret string, at time.Time) (string, error) {
	secret = strings.TrimRight(strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", "")), "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil || len(key) == 0 {
		return "", errors.New("invalid TOTP secret")
	}
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(message[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	value := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	return strconv.FormatInt(int64(value%1_000_000)+1_000_000, 10)[1:], nil
}
