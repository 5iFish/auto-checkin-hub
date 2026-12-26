package browser

import (
	"encoding/json"
	"errors"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/5iFish/auto-checkin-hub/internal/provider"
	"github.com/go-rod/rod/lib/proto"
)

type residentStorageItem struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type residentOriginStorage struct {
	Origin         string                `json:"origin"`
	LocalStorage   []residentStorageItem `json:"local_storage,omitempty"`
	SessionStorage []residentStorageItem `json:"session_storage,omitempty"`
}

type residentBrowserState struct {
	Cookies  []*proto.NetworkCookie  `json:"cookies,omitempty"`
	Storages []residentOriginStorage `json:"storages,omitempty"`
}

func (s *rodSession) CaptureResidentState() ([]byte, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.page == nil || s.browser == nil {
		return nil, errors.New("persistent browser page is unavailable")
	}
	allowedOrigins := s.currentAllowedOrigins()
	state := residentBrowserState{}
	cookies, err := (proto.NetworkGetAllCookies{}).Call(s.page)
	if err != nil {
		return nil, err
	}
	for _, cookie := range cookies.Cookies {
		if cookie != nil && cookieAllowed(cookie.Domain, allowedOrigins) {
			state.Cookies = append(state.Cookies, cookie)
		}
	}
	if err := (proto.DOMStorageEnable{}).Call(s.page); err != nil {
		return nil, err
	}
	for _, rawOrigin := range allowedOrigins {
		origin, err := normalizedOrigin(rawOrigin)
		if err != nil {
			continue
		}
		storage := residentOriginStorage{Origin: origin}
		for _, local := range []bool{true, false} {
			id := &proto.DOMStorageStorageID{SecurityOrigin: origin, IsLocalStorage: local}
			items, err := (proto.DOMStorageGetDOMStorageItems{StorageID: id}).Call(s.page)
			if err != nil {
				continue
			}
			for _, item := range items.Entries {
				if len(item) != 2 || sensitiveStorageKey(item[0]) {
					continue
				}
				saved := residentStorageItem{Key: item[0], Value: item[1]}
				if local {
					storage.LocalStorage = append(storage.LocalStorage, saved)
				} else {
					storage.SessionStorage = append(storage.SessionStorage, saved)
				}
			}
		}
		state.Storages = append(state.Storages, storage)
	}
	return json.Marshal(state)
}

func (s *rodSession) RestoreResidentState(encoded []byte) error {
	var state residentBrowserState
	if err := json.Unmarshal(encoded, &state); err != nil {
		return errors.New("saved browser session state is invalid")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.page == nil {
		return errors.New("persistent browser page is unavailable")
	}
	allowedOrigins := s.currentAllowedOrigins()
	params := make([]*proto.NetworkCookieParam, 0, len(state.Cookies))
	for _, cookie := range state.Cookies {
		if cookie == nil || !cookieAllowed(cookie.Domain, allowedOrigins) {
			continue
		}
		params = append(params, &proto.NetworkCookieParam{Name: cookie.Name, Value: cookie.Value, Domain: cookie.Domain, Path: cookie.Path, Secure: cookie.Secure, HTTPOnly: cookie.HTTPOnly, SameSite: cookie.SameSite, Expires: cookie.Expires})
	}
	if len(params) > 0 {
		if err := (proto.NetworkSetCookies{Cookies: params}).Call(s.page); err != nil {
			return err
		}
	}
	if len(state.Storages) == 0 {
		return nil
	}
	if err := (proto.DOMStorageEnable{}).Call(s.page); err != nil {
		log.Printf("browser restore_dom_storage_enable_skipped reason=%v", err)
		return nil
	}
	for _, storage := range state.Storages {
		origin, err := normalizedOrigin(storage.Origin)
		if err != nil || !AllowedURL(origin, allowedOrigins) {
			continue
		}
		for _, pair := range []struct {
			local bool
			items []residentStorageItem
		}{{true, storage.LocalStorage}, {false, storage.SessionStorage}} {
			if len(pair.items) == 0 {
				continue
			}
			id := &proto.DOMStorageStorageID{SecurityOrigin: origin, IsLocalStorage: pair.local}
			for _, item := range pair.items {
				if sensitiveStorageKey(item.Key) {
					continue
				}
				if err := (proto.DOMStorageSetDOMStorageItem{StorageID: id, Key: item.Key, Value: item.Value}).Call(s.page); err != nil {
					// On freshly opened about:blank pages, Chromium rejects DOMStorage
					// writes for origins without an active frame; cookies + persistent
					// profile LevelDB already carry session continuity.
					log.Printf("browser restore_dom_storage_skipped origin=%s local=%t reason=%v", origin, pair.local, err)
					break
				}
			}
		}
	}
	return nil
}

func normalizedOrigin(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", errors.New("invalid origin")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

func cookieAllowed(domain string, origins []string) bool {
	domain = strings.TrimPrefix(strings.ToLower(domain), ".")
	for _, raw := range origins {
		origin, err := normalizedOrigin(raw)
		if err != nil {
			continue
		}
		host, err := url.Parse(origin)
		if err == nil && (domain == strings.ToLower(host.Hostname()) || strings.HasSuffix(strings.ToLower(host.Hostname()), "."+domain)) {
			return true
		}
	}
	return false
}

func sensitiveStorageKey(key string) bool {
	key = strings.ToLower(key)
	for _, word := range []string{"pass", "passwd", "otp", "totp", "verification", "captcha", "auth_code", "verify_code"} {
		if strings.Contains(key, word) {
			return true
		}
	}
	return false
}

// DecodeResidentCookies extracts non-expired ChallengeCookies from a serialized
// resident browser state snapshot so persistence hooks can synchronize
// AccountRuntimeState.BrowserCookies alongside ResidentState.
func DecodeResidentCookies(encoded []byte) []provider.ChallengeCookie {
	if len(encoded) == 0 {
		return nil
	}
	var state residentBrowserState
	if err := json.Unmarshal(encoded, &state); err != nil || len(state.Cookies) == 0 {
		return nil
	}
	now := time.Now()
	out := make([]provider.ChallengeCookie, 0, len(state.Cookies))
	for _, c := range state.Cookies {
		if c == nil || c.Name == "" || c.Domain == "" {
			continue
		}
		var expires time.Time
		if !c.Session && c.Expires > 0 {
			expires = time.Unix(int64(c.Expires), 0).UTC()
			if !expires.After(now) {
				continue
			}
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		candidate := Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     path,
			Secure:   c.Secure,
			HTTPOnly: c.HTTPOnly,
			Expires:  expires,
		}
		if ShouldSkipSavedCookie(candidate) {
			continue
		}
		out = append(out, provider.ChallengeCookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     path,
			Secure:   c.Secure,
			HTTPOnly: c.HTTPOnly,
			Expires:  expires,
		})
	}
	return out
}
