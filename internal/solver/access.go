package solver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/5iFish/auto-checkin-hub/internal/browser"
	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/5iFish/auto-checkin-hub/internal/storage"
)

// StoreResolver builds browser authorization exclusively from a stored account and its Vault credentials.
func StoreResolver(store *storage.Store) func(context.Context, provider.ChallengeRequest) (Access, error) {
	return func(ctx context.Context, request provider.ChallengeRequest) (Access, error) {
		if store == nil || request.AccountID <= 0 {
			return Access{}, errors.New("challenge has no trusted account identity")
		}
		account, err := store.GetAccount(ctx, request.AccountID)
		if err != nil || account.SiteType != string(request.Site) {
			return Access{}, errors.New("challenge account is unavailable")
		}
		base, err := url.Parse(account.BaseURL)
		if err != nil || base.Host == "" || base.User != nil {
			return Access{}, errors.New("stored account URL is invalid")
		}
		siteOrigin, err := browser.Origin(account.BaseURL)
		if err != nil {
			return Access{}, err
		}
		records, err := store.ListCredentials(ctx, account.ID)
		if err != nil {
			return Access{}, err
		}
		values := make(map[string][]byte, len(records))
		versions := make(map[string]uint64, len(records))
		text := make(map[string]string, len(records))
		for name, record := range records {
			values[name] = append([]byte(nil), record.Value...)
			versions[name] = record.Version
			text[name] = string(record.Value)
		}
		access := Access{
			AccountID:          account.ID,
			ProfileKey:         fmt.Sprintf("account:%d", account.ID),
			AllowedOrigins:     []string{siteOrigin},
			CredentialVersions: versions,
			CredentialValues:   values,
			AuthMode:           account.AuthMode,
			OAuthProvider:      strings.ToLower(strings.TrimSpace(text["oauth_provider"])),
			SiteOrigin:         siteOrigin,
		}
		if access.OAuthProvider != "" {
			switch access.OAuthProvider {
			case "github":
				access.OAuthOrigin = "https://github.com"
				access.OAuthOrigins = []string{"https://github.com"}
			case "linuxdo":
				access.OAuthOrigin = "https://connect.linux.do"
				access.OAuthOrigins = []string{"https://connect.linux.do", "https://linux.do"}
			}
			if len(access.OAuthOrigins) > 0 {
				access.AllowedOrigins = append(access.AllowedOrigins, access.OAuthOrigins...)
			}
		}

		access.Cookies = append(access.Cookies, parseCookies(text["cookie"], base)...)
		access.Cookies = append(access.Cookies, parseCookies(text["refresh_cookie"], base)...)
		access.Cookies = append(access.Cookies, parseCookies(text["oauth_site_cookie"], base)...)
		access.Cookies = append(access.Cookies, parseOAuthCookies(text["oauth_cookie"], access.OAuthProvider, access.OAuthOrigins)...)
		// 显式 HTTP 凭据优先于旧浏览器快照，避免重新注入已被手工或 HTTP 更新的同名 Cookie。
		fresh := map[string]bool{}
		for _, c := range access.Cookies {
			fresh[strings.ToLower(c.Domain)+"|"+c.Path+"|"+c.Name] = true
		}
		// 完整带域 Cookie 供远程 CDP 恢复；保留原始 Domain（如 .linux.do）与 HttpOnly，
		// 跳过残留的非 HttpOnly / 过期 Cloudflare 临时 Cookie，杜绝 host-only 与 .domain 双份冲突。
		var saved []browser.Cookie
		if json.Unmarshal(values["browser_cookies"], &saved) == nil {
			for _, c := range saved {
				if browser.ShouldSkipSavedCookie(c) {
					continue
				}
				exactKey := strings.ToLower(c.Domain) + "|" + c.Path + "|" + c.Name
				hostKey := strings.TrimPrefix(strings.ToLower(c.Domain), ".") + "|" + c.Path + "|" + c.Name
				if !fresh[exactKey] && !fresh[hostKey] && cookieAllowed(c, access.AllowedOrigins) && (c.Expires.IsZero() || c.Expires.After(time.Now())) {
					access.Cookies = append(access.Cookies, c)
				}
			}
		}

		if username := firstCredential(text, "username", "email"); username != "" && text["password"] != "" {
			access.Logins = append(access.Logins, Login{
				Input: browser.LoginInput{
					Origin: siteOrigin, Username: username, Password: text["password"],
					UsernameSelector: text["login_username_selector"], PasswordSelector: text["login_password_selector"],
					OTPSelector: text["login_otp_selector"], SubmitSelector: text["login_submit_selector"],
				},
				TOTPSecret: text["totp_secret"],
			})
		}
		if oauthUser := strings.TrimSpace(text["oauth_username"]); oauthUser != "" && text["oauth_password"] != "" && len(access.OAuthOrigins) > 0 {
			for _, origin := range access.OAuthOrigins {
				access.Logins = append(access.Logins, Login{
					Input: browser.LoginInput{
						Origin:   origin,
						Username: oauthUser,
						Password: text["oauth_password"],
					},
					TOTPSecret: text["oauth_totp_secret"],
				})
			}
		}

		kind := string(request.Type)
		if action := request.Metadata["action"]; action == "login" || action == "totp" {
			kind = action
		}
		if kind == "" || kind == string(provider.ChallengeUnknown) {
			kind = "waf"
		}
		access.Goal = browser.Goal{Kind: kind, SuccessSelector: text["challenge_success_selector"], ChallengeSelector: text["challenge_selector"], TokenSelector: text["challenge_token_selector"]}
		if kind == "turnstile" && access.Goal.TokenSelector == "" {
			access.Goal.TokenSelector = `input[name="cf-turnstile-response"]`
		}
		switch request.Metadata["action"] {
		case "browser_action":
			responseURL, err := resolveOptionalResponseURL(account.BaseURL, siteOrigin, text["checkin_response_url"], text["checkin_path"])
			if err != nil {
				return Access{}, err
			}
			responseKey := strings.TrimSpace(text["checkin_response_success_key"])
			if responseURL != "" && responseKey == "" {
				responseKey = "success"
			}
			successSelector := strings.TrimSpace(text["checkin_success_selector"])
			if successSelector == "" {
				successSelector = strings.TrimSpace(text["challenge_success_selector"])
			}
			alreadySelector := strings.TrimSpace(text["checkin_already_selector"])
			access.Goal = browser.Goal{
				Kind:               "browser_action",
				Timezone:           account.Timezone,
				ResponseURL:        responseURL,
				ResponseSuccessKey: responseKey,
				SuccessSelector:    successSelector,
				AlreadySelector:    alreadySelector,
				ChallengeSelector:  text["challenge_selector"],
			}
		case "oauth":
			if access.OAuthOrigin == "" || request.Metadata["provider"] != access.OAuthProvider {
				return Access{}, errors.New("OAuth provider does not match stored account configuration")
			}
			callback := request.Metadata["callback_url"]
			if callback == "" || !browser.AllowedURL(callback, []string{siteOrigin}) {
				return Access{}, errors.New("OAuth callback must belong to the account site")
			}
			if request.Metadata["state"] == "" || request.Metadata["state"] != text["oauth_state"] {
				return Access{}, errors.New("OAuth state must match the saved provider flow")
			}
			access.Goal = browser.Goal{Kind: "oauth", CallbackURL: callback, OAuthState: text["oauth_state"]}
		case "login", "totp":
			access.Goal.Kind = request.Metadata["action"]
		}
		access.Goal.SessionOrigin = siteOrigin
		access.Goal.SessionTokenKey = storageKey(text["browser_token_storage_key"])
		access.Goal.SessionStorageTokenKey = storageKey(text["browser_session_token_storage_key"])
		access.LocalStorage, access.SessionStorage = browserStorageInjection(text)
		if !browser.AllowedURL(request.URL, access.AllowedOrigins) {
			return Access{}, errors.New("challenge URL is outside the configured account origins")
		}
		return access, nil
	}
}

func browserStorageInjection(text map[string]string) ([]browser.StorageValue, []browser.StorageValue) {
	local := make([]browser.StorageValue, 0, 3)
	session := make([]browser.StorageValue, 0, 1)
	localSeen := map[string]bool{}
	sessionSeen := map[string]bool{}
	add := func(target *[]browser.StorageValue, seen map[string]bool, rawKey, value string) {
		key := storageKey(rawKey)
		if key == "" || seen[key] || !validStorageValue(value) {
			return
		}
		seen[key] = true
		*target = append(*target, browser.StorageValue{Key: key, Value: value})
	}
	token := strings.TrimSpace(firstCredential(text, "access_token", "pat", "token"))
	if !validStorageValue(token) {
		return local, session
	}
	rawTokenKey := strings.TrimSpace(text["browser_token_storage_key"])
	rawSessionTokenKey := strings.TrimSpace(text["browser_session_token_storage_key"])
	if rawTokenKey == "" && rawSessionTokenKey == "" {
		return local, session
	}
	tokenKey := storageKey(rawTokenKey)
	sessionTokenKey := storageKey(rawSessionTokenKey)
	if rawTokenKey != "" && tokenKey != "" {
		add(&local, localSeen, tokenKey, token)
	}
	if rawSessionTokenKey != "" && sessionTokenKey != "" {
		add(&session, sessionSeen, sessionTokenKey, token)
	}
	if tokenKey == "" && sessionTokenKey == "" {
		return local, session
	}
	userID := strings.TrimSpace(text["user_id"])
	if userID == "" || len([]rune(userID)) > 128 || containsStorageControl(userID) {
		return local, session
	}
	add(&local, localSeen, text["browser_user_storage_key"], userID)
	if key := storageKey(text["browser_user_json_storage_key"]); key != "" && !localSeen[key] {
		var encoded []byte
		if numeric, err := strconv.ParseInt(userID, 10, 64); err == nil && numeric > 0 {
			encoded = []byte(`{"id":` + strconv.FormatInt(numeric, 10) + `}`)
		} else if raw, err := json.Marshal(map[string]string{"id": userID}); err == nil {
			encoded = raw
		}
		add(&local, localSeen, key, string(encoded))
	}
	return local, session
}

func storageKey(raw string) string {
	key := strings.TrimSpace(raw)
	if key == "" || !utf8.ValidString(key) || len(key) > maxStorageKeyBytes || containsStorageControl(key) {
		return ""
	}
	return key
}

const maxStorageKeyBytes = 128

func validStorageValue(value string) bool {
	return value != "" && utf8.ValidString(value) && len(value) <= 16<<10 && !containsStorageControl(value)
}

func containsStorageControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// StorePersister stores browser cookies and short-lived challenge tokens using credential CAS.
func StorePersister(store *storage.Store) func(context.Context, Access, Result) error {
	return func(ctx context.Context, access Access, result Result) error {
		if store == nil || access.AccountID <= 0 {
			return errors.New("challenge persistence has no account identity")
		}
		accountURL, err := url.Parse(access.SiteOrigin)
		if err != nil || accountURL.Hostname() == "" {
			return errors.New("challenge site origin is invalid")
		}
		oauthOrigins := oauthOriginsFor(access)
		oauthURLs := make([]*url.URL, 0, len(oauthOrigins))
		for _, origin := range oauthOrigins {
			if parsed, parseErr := url.Parse(origin); parseErr == nil && parsed.Hostname() != "" {
				oauthURLs = append(oauthURLs, parsed)
			}
		}
		grouped := map[string][]browser.Cookie{}
		for _, cookie := range result.Cookies {
			if !cookieAllowed(cookie, access.AllowedOrigins) {
				continue
			}
			domain := strings.TrimPrefix(strings.ToLower(cookie.Domain), ".")
			if domain == "" {
				continue
			}
			if domain == strings.ToLower(accountURL.Hostname()) || strings.HasSuffix(strings.ToLower(accountURL.Hostname()), "."+domain) {
				grouped["site"] = append(grouped["site"], cookie)
				continue
			}
			for _, oauthURL := range oauthURLs {
				if domain == strings.ToLower(oauthURL.Hostname()) || strings.HasSuffix(strings.ToLower(oauthURL.Hostname()), "."+domain) {
					grouped["oauth"] = append(grouped["oauth"], cookie)
					break
				}
			}
		}
		updates := map[string][]byte{}
		allowed := []browser.Cookie{}
		for _, c := range result.Cookies {
			if cookieAllowed(c, access.AllowedOrigins) && !browser.ShouldSkipSavedCookie(c) {
				allowed = append(allowed, c)
			}
		}
		if len(allowed) > 0 {
			encoded, err := json.Marshal(allowed)
			if err != nil {
				return err
			}
			updates["browser_cookies"] = encoded
		}
		if len(grouped["site"]) > 0 {
			if header := CookieHeader(grouped["site"], access.SiteOrigin+"/"); header != "" {
				updates["cookie"] = []byte(header)
				if access.AuthMode == "oauth" {
					updates["oauth_site_cookie"] = []byte(header)
				}
			}
		}
		if len(grouped["oauth"]) > 0 {
			header := ""
			for _, origin := range oauthOrigins {
				part := CookieHeader(grouped["oauth"], origin+"/")
				if part == "" {
					continue
				}
				parsed := (&http.Request{Header: http.Header{"Cookie": []string{part}}}).Cookies()
				batch := make([]browser.Cookie, 0, len(parsed))
				for _, ck := range parsed {
					if browser.IsTransientOAuthCookie(ck.Name) {
						continue
					}
					batch = append(batch, browser.Cookie{Name: ck.Name, Value: ck.Value})
				}
				header = mergeCookieHeader(header, batch)
			}
			if header != "" {
				updates["oauth_cookie"] = []byte(header)
			}
		}
		if result.SiteToken != "" {
			updates["access_token"] = []byte(result.SiteToken)
			updates["access_expires_at"] = nil
		}
		// 一次性 Turnstile Token 不作为持久会话 Token；仅随下一次请求传递。

		values := map[string][]byte{}
		expected := map[string]uint64{}
		for name, value := range updates {
			if old, ok := access.CredentialValues[name]; ok && string(old) == string(value) {
				continue
			}
			values[name] = value
			expected[name] = access.CredentialVersions[name]
		}
		if len(values) == 0 {
			return nil
		}
		return store.PutCredentialsCAS(ctx, access.AccountID, values, expected)
	}
}

func parseOAuthCookies(raw, oauthProvider string, origins []string) []browser.Cookie {
	if strings.TrimSpace(raw) == "" || len(origins) == 0 {
		return nil
	}
	targetOrigins := origins
	if oauthProvider == "linuxdo" {
		// LinuxDO 论坛会话 Cookie（_t/_forum_session/authentication_data 等）仅注入 https://linux.do，
		// 禁止全量注入 connect.linux.do，避免 Cookie 请求头超限触发 Cloudflare 520。
		targetOrigins = []string{"https://linux.do"}
	}
	var out []browser.Cookie
	for _, origin := range targetOrigins {
		oauthURL, err := url.Parse(origin)
		if err != nil || oauthURL.Hostname() == "" {
			continue
		}
		for _, c := range parseCookies(raw, oauthURL) {
			if browser.IsTransientOAuthCookie(c.Name) {
				continue
			}
			out = append(out, c)
		}
	}
	return out
}

func parseCookies(raw string, target *url.URL) []browser.Cookie {
	if raw == "" || target == nil || target.Hostname() == "" {
		return nil
	}
	req := &http.Request{Header: http.Header{"Cookie": []string{raw}}}
	cookies := req.Cookies()
	out := make([]browser.Cookie, 0, len(cookies))
	for _, cookie := range cookies {
		if cookie.Name == "" || strings.ContainsAny(cookie.Value, "\r\n") {
			continue
		}
		out = append(out, browser.Cookie{Name: cookie.Name, Value: cookie.Value, Domain: target.Hostname(), Path: "/", Secure: target.Scheme == "https"})
	}
	return out
}

func mergeCookieHeader(raw string, cookies []browser.Cookie) string {
	values := map[string]string{}
	for _, cookie := range (&http.Request{Header: http.Header{"Cookie": []string{raw}}}).Cookies() {
		values[cookie.Name] = cookie.Value
	}
	for _, cookie := range cookies {
		if cookie.Name != "" && !strings.ContainsAny(cookie.Name, ";=\r\n \t") && !strings.ContainsAny(cookie.Value, ";\r\n") {
			values[cookie.Name] = cookie.Value
		}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+values[key])
	}
	return strings.Join(parts, "; ")
}

func firstCredential(values map[string]string, keys ...string) string {
	for _, key := range keys {
		if strings.TrimSpace(values[key]) != "" {
			return values[key]
		}
	}
	return ""
}

func cookieAllowed(c browser.Cookie, origins []string) bool {
	if c.Name == "" || strings.ContainsAny(c.Name, ";=\r\n \t") || strings.ContainsAny(c.Value, ";\r\n") {
		return false
	}
	domain := strings.TrimPrefix(strings.ToLower(c.Domain), ".")
	for _, origin := range origins {
		u, err := url.Parse(origin)
		if err == nil && domain == strings.ToLower(u.Hostname()) {
			return true
		}
	}
	return false
}

func oauthOriginsFor(access Access) []string {
	if len(access.OAuthOrigins) > 0 {
		return access.OAuthOrigins
	}
	if access.OAuthOrigin != "" {
		return []string{access.OAuthOrigin}
	}
	return nil
}

func safeRelativePath(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "\\\r\n") {
		return false
	}
	u, err := url.Parse(path)
	return err == nil && u.Host == "" && u.Scheme == "" && u.Fragment == "" && !strings.Contains(u.Path, "..")
}

func resolveOptionalResponseURL(baseURL, siteOrigin, responseURL, legacyPath string) (string, error) {
	raw := strings.TrimSpace(responseURL)
	if raw == "" {
		raw = strings.TrimSpace(legacyPath)
	}
	if raw == "" {
		return "", nil
	}
	if strings.HasPrefix(raw, "/") {
		if !safeRelativePath(raw) {
			return "", errors.New("stored check-in response path is invalid")
		}
		endpoint, err := url.Parse(strings.TrimRight(baseURL, "/") + raw)
		if err != nil {
			return "", err
		}
		return endpoint.String(), nil
	}
	if !browser.AllowedURL(raw, []string{siteOrigin}) {
		return "", errors.New("stored check-in response URL is outside the account origin")
	}
	return raw, nil
}
