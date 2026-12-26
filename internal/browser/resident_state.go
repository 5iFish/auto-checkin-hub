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
	currentOrigin := ""
	if info, err := s.page.Info(); err == nil && info != nil {
		if o, oErr := Origin(info.URL); oErr == nil {
			currentOrigin = o
		}
	}
	domStorageEnabled := false
	for _, storage := range state.Storages {
		origin, err := normalizedOrigin(storage.Origin)
		if err != nil || !AllowedURL(origin, allowedOrigins) {
			continue
		}
		localItems := filterResidentStorageItems(storage.LocalStorage)
		sessionItems := filterResidentStorageItems(storage.SessionStorage)
		if len(localItems) == 0 && len(sessionItems) == 0 {
			continue
		}
		// Only call CDP DOMStorage.setDOMStorageItem directly when the active page
		// is already on the target origin; on freshly opened about:blank pages
		// Chromium rejects DOMStorage writes with "-32000 Frame not found for the
		// given storage id", so we install a one-shot origin-scoped EvalOnNewDocument
		// hook instead.
		if currentOrigin != "" && strings.EqualFold(currentOrigin, origin) {
			if !domStorageEnabled {
				if err := (proto.DOMStorageEnable{}).Call(s.page); err != nil {
					log.Printf("browser restore_dom_storage_enable_skipped reason=%v", err)
				} else {
					domStorageEnabled = true
				}
			}
			if domStorageEnabled && s.applyDOMStorageDirectLocked(origin, localItems, sessionItems) {
				continue
			}
		}
		script, ok := buildResidentStorageRestoreScript(origin, localItems, sessionItems)
		if !ok {
			continue
		}
		remove, err := s.page.EvalOnNewDocument(script)
		if err != nil {
			log.Printf("browser restore_dom_storage_hook_skipped origin=%s reason=%v", origin, err)
			continue
		}
		s.registerResidentStorageRestore(origin, remove)
	}
	return nil
}

func (s *rodSession) applyDOMStorageDirectLocked(origin string, localItems, sessionItems []residentStorageItem) bool {
	for _, pair := range []struct {
		local bool
		items []residentStorageItem
	}{{true, localItems}, {false, sessionItems}} {
		if len(pair.items) == 0 {
			continue
		}
		id := &proto.DOMStorageStorageID{SecurityOrigin: origin, IsLocalStorage: pair.local}
		for _, item := range pair.items {
			if err := (proto.DOMStorageSetDOMStorageItem{StorageID: id, Key: item.Key, Value: item.Value}).Call(s.page); err != nil {
				return false
			}
		}
	}
	return true
}

func filterResidentStorageItems(items []residentStorageItem) []residentStorageItem {
	if len(items) == 0 {
		return nil
	}
	out := make([]residentStorageItem, 0, len(items))
	for _, item := range items {
		if strings.TrimSpace(item.Key) == "" || sensitiveStorageKey(item.Key) {
			continue
		}
		out = append(out, item)
	}
	return out
}

// buildResidentStorageRestoreScript generates a top-frame, origin-scoped script
// that restores saved localStorage/sessionStorage entries without overwriting
// keys already populated by explicit Vault storage injection.
func buildResidentStorageRestoreScript(origin string, localItems, sessionItems []residentStorageItem) (string, bool) {
	normOrigin, err := normalizedOrigin(origin)
	if err != nil {
		return "", false
	}
	local := filterResidentStorageItems(localItems)
	session := filterResidentStorageItems(sessionItems)
	if len(local) == 0 && len(session) == 0 {
		return "", false
	}
	encoded, err := json.Marshal(map[string]any{
		"origin":  normOrigin,
		"local":   local,
		"session": session,
	})
	if err != nil {
		return "", false
	}
	script := `(() => {
  const config = ` + string(encoded) + `;
  if (window.top !== window) return;
  let expectedOrigin = '';
  try { expectedOrigin = new URL(config.origin).origin; } catch (_) { return; }
  if (location.origin !== expectedOrigin) return;
  try {
    for (const item of config.local || []) {
      if (localStorage.getItem(item.key) === null) localStorage.setItem(item.key, item.value);
    }
  } catch (_) {}
  try {
    for (const item of config.session || []) {
      if (sessionStorage.getItem(item.key) === null) sessionStorage.setItem(item.key, item.value);
    }
  } catch (_) {}
})();`
	return script, true
}

func (s *rodSession) registerResidentStorageRestore(origin string, remove func() error) {
	if remove == nil {
		return
	}
	key := strings.ToLower(strings.TrimSpace(origin))
	s.storageMu.Lock()
	if s.residentRestores == nil {
		s.residentRestores = map[string]func() error{}
	}
	prev := s.residentRestores[key]
	s.residentRestores[key] = remove
	s.storageMu.Unlock()
	if prev != nil {
		_ = prev()
	}
}

func (s *rodSession) finishResidentStorageRestoreForURL(raw string) {
	current, err := Origin(raw)
	if err != nil {
		return
	}
	key := strings.ToLower(current)
	s.storageMu.Lock()
	remove := s.residentRestores[key]
	if remove != nil {
		delete(s.residentRestores, key)
	}
	s.storageMu.Unlock()
	if remove != nil {
		_ = remove()
	}
}

func (s *rodSession) discardResidentStorageRestore() {
	s.storageMu.Lock()
	restores := s.residentRestores
	s.residentRestores = nil
	s.storageMu.Unlock()
	for _, remove := range restores {
		if remove != nil {
			_ = remove()
		}
	}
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
