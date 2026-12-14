package browser

import "strings"

const minRedactedCookieLen = 8

// IsCloudflareCookie reports whether name is a Cloudflare challenge or bot-management cookie
// that is bound to a specific browser session/IP/UA and must not be blindly copied across clients.
func IsCloudflareCookie(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "cf_clearance", "__cf_ob", "__cf_bm", "_cfuvid", "__cfruid", "__cfduid", "__cflb":
		return true
	}
	return strings.HasPrefix(lower, "cf_chl_") || strings.HasPrefix(lower, "__cf_")
}

// IsTrackingCookie reports whether name is an analytics/tracking cookie that only inflates
// Cookie headers without contributing to authentication.
func IsTrackingCookie(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "_ga", "_gid", "_gat", "_fbp", "_fbc":
		return true
	}
	return strings.HasPrefix(lower, "_ga_") || strings.HasPrefix(lower, "_gat_") || strings.HasPrefix(lower, "_gcl_")
}

// IsTransientOAuthCookie reports whether name should be stripped from user-supplied
// oauth_cookie strings before injecting into browsers or HTTP OAuth clients.
func IsTransientOAuthCookie(name string) bool {
	return IsCloudflareCookie(name) || IsTrackingCookie(name)
}

// IsLinuxDoForumCookie reports whether name is a linux.do Discourse forum cookie that
// must never be sent to connect.linux.do.
func IsLinuxDoForumCookie(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "_t", "_forum_session", "authentication_data", "destination_url", "cn", "theme_ids", "g_state", "_bypass_cache":
		return true
	}
	return strings.HasPrefix(lower, "discourse_")
}

// ShouldRedactCookieValue enforces a minimum length before adding a cookie value to the
// screenshot text-masking list so short values like 1-char retry counters (cf_chl_rc_ni)
// cannot black out ordinary page text or HTTP error codes.
func ShouldRedactCookieValue(value string) bool {
	return len(strings.TrimSpace(value)) >= minRedactedCookieLen
}

// ShouldCleanProfileCookie reports whether an existing cookie in a persistent Chromium
// profile is a stale Cloudflare/polluting cookie that should be removed via CDP
// Network.deleteCookies before navigation.
func ShouldCleanProfileCookie(c Cookie) bool {
	domain := strings.ToLower(strings.TrimSpace(c.Domain))
	name := strings.ToLower(strings.TrimSpace(c.Name))
	if name == "" {
		return false
	}
	if strings.HasPrefix(name, "cf_chl_") {
		return true
	}
	if domain == "connect.linux.do" {
		if IsCloudflareCookie(name) || IsTrackingCookie(name) || IsLinuxDoForumCookie(name) {
			return true
		}
	}
	// Host-only non-HttpOnly Cloudflare cookies were injected from raw Cookie headers
	// and can shadow valid HttpOnly domain cookies (e.g. .linux.do cf_clearance).
	if !strings.HasPrefix(domain, ".") && !c.HTTPOnly && IsCloudflareCookie(name) {
		return true
	}
	return false
}

// ShouldSkipSavedCookie reports whether a browser cookie snapshot entry should be omitted
// from browser_cookies persistence/replay. Valid HttpOnly domain cf_clearance cookies are kept.
func ShouldSkipSavedCookie(c Cookie) bool {
	if ShouldCleanProfileCookie(c) {
		return true
	}
	name := strings.ToLower(strings.TrimSpace(c.Name))
	if IsTrackingCookie(name) {
		return true
	}
	if IsCloudflareCookie(name) {
		// Only keep genuine HttpOnly cf_clearance; drop short-lived __cf_ob/__cf_bm/_cfuvid/cf_chl_*.
		return name != "cf_clearance" || !c.HTTPOnly
	}
	return false
}
