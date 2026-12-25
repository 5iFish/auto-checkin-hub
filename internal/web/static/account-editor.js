"use strict";

const AccountEditor = (() => {
  const DEFAULT_ACCOUNT_CAPABILITIES = {
    default_schedule: { checkin_at: "09:00", jitter_minutes: 10, timezone: "Asia/Shanghai" },
    canonical_secret_keys: [
      "access_token",
      "refresh_token",
      "username",
      "password",
      "totp_secret",
      "cookie",
      "refresh_cookie",
      "oauth_cookie",
      "oauth_username",
      "oauth_password",
      "oauth_totp_secret",
    ],
    sites: {
      newapi: {
        site_type: "newapi",
        default_page_path: "/console",
        default_auth_mode: "token",
        default_checkin_mode: "api",
        default_jitter_minutes: 10,
        oauth_providers: ["github", "linuxdo"],
        supports_custom_api_path: false,
        supports_refresh_token: false,
        supports_totp: false,
        supports_user_id: true,
        auth_mode_order: ["token", "password", "cookie", "oauth"],
        auth_modes: {
          token: { mode: "token", checkin_modes: ["api", "browser_action"], secret_fields: ["access_token"], required_any_of: [["access_token"]] },
          password: { mode: "password", checkin_modes: ["api", "login", "browser_action"], secret_fields: ["username", "password"], required_any_of: [["username", "password"]] },
          cookie: { mode: "cookie", checkin_modes: ["api", "login", "browser_action"], secret_fields: ["cookie", "refresh_cookie"], required_any_of: [["cookie"], ["refresh_cookie"]] },
          oauth: { mode: "oauth", checkin_modes: ["api", "login", "browser_action"], secret_fields: ["oauth_cookie", "oauth_username", "oauth_password", "oauth_totp_secret"], required_any_of: [["oauth_cookie"], ["oauth_username", "oauth_password"]], config_fields: ["oauth_provider"] },
        },
      },
      sub2api: {
        site_type: "sub2api",
        default_page_path: "/dashboard",
        default_auth_mode: "token",
        default_checkin_mode: "api",
        default_jitter_minutes: 10,
        oauth_providers: ["github", "linuxdo"],
        supports_custom_api_path: true,
        supports_refresh_token: true,
        supports_totp: true,
        supports_user_id: false,
        auth_mode_order: ["token", "password", "cookie", "oauth"],
        auth_modes: {
          token: { mode: "token", checkin_modes: ["api", "browser_action"], secret_fields: ["access_token", "refresh_token"], required_any_of: [["access_token"], ["refresh_token"]] },
          password: { mode: "password", checkin_modes: ["api", "login", "browser_action"], secret_fields: ["username", "password", "totp_secret"], required_any_of: [["username", "password"]] },
          cookie: { mode: "cookie", checkin_modes: ["api", "browser_action"], secret_fields: ["cookie"], required_any_of: [["cookie"]] },
          oauth: { mode: "oauth", checkin_modes: ["api", "login", "browser_action"], secret_fields: ["oauth_cookie", "oauth_username", "oauth_password", "oauth_totp_secret"], required_any_of: [["oauth_cookie"], ["oauth_username", "oauth_password"]], config_fields: ["oauth_provider"] },
        },
      },
    },
  };

  function getSiteCapabilities(capabilities, siteType) {
    const matrix = capabilities && capabilities.sites ? capabilities : DEFAULT_ACCOUNT_CAPABILITIES;
    return matrix.sites[siteType] || DEFAULT_ACCOUNT_CAPABILITIES.sites[siteType] || DEFAULT_ACCOUNT_CAPABILITIES.sites.newapi;
  }

  function getAuthModeCapabilities(capabilities, siteType, authMode) {
    const site = getSiteCapabilities(capabilities, siteType);
    return site.auth_modes?.[authMode] || site.auth_modes?.[site.default_auth_mode] || { mode: authMode, checkin_modes: ["api"], secret_fields: [], required_any_of: [] };
  }

  function allowedCheckInModes(capabilities, siteType, authMode) {
    const modes = getAuthModeCapabilities(capabilities, siteType, authMode).checkin_modes;
    return Array.isArray(modes) && modes.length ? modes : ["api"];
  }

  function resolveCheckInMode(capabilities, siteType, authMode, currentMode) {
    const allowed = allowedCheckInModes(capabilities, siteType, authMode);
    if (allowed.includes(currentMode)) return currentMode;
    return allowed[0];
  }

  function defaultPagePath(capabilities, siteType) {
    return getSiteCapabilities(capabilities, siteType).default_page_path || (siteType === "sub2api" ? "/dashboard" : "/console");
  }

  function shouldShowUserID(capabilities, siteType, browserSPA) {
    const site = getSiteCapabilities(capabilities, siteType);
    if (site.supports_user_id) return true;
    const spa = browserSPA || {};
    return Boolean(String(spa.user_id_key || "").trim() || String(spa.user_json_key || "").trim());
  }

  function normalizeAccountConfig(raw) {
    const cfg = raw && typeof raw === "object" ? raw : {};
    const checkin = cfg.checkin && typeof cfg.checkin === "object" ? cfg.checkin : {};
    const verification = cfg.verification && typeof cfg.verification === "object" ? cfg.verification : {};
    const browserSPA = cfg.browser_spa && typeof cfg.browser_spa === "object" ? cfg.browser_spa : {};
    const loginSelectors = cfg.login_selectors && typeof cfg.login_selectors === "object" ? cfg.login_selectors : {};
    return {
      user_id: String(cfg.user_id || "").trim(),
      oauth_provider: String(cfg.oauth_provider || "").trim().toLowerCase(),
      checkin: {
        api_path: String(checkin.api_path || "").trim(),
        page_path: String(checkin.page_path || "").trim(),
      },
      verification: {
        auto_verify: Boolean(verification.auto_verify),
        response_url: String(verification.response_url || "").trim(),
        response_success_key: String(verification.response_success_key || "").trim(),
        success_selector: String(verification.success_selector || "").trim(),
        already_selector: String(verification.already_selector || "").trim(),
        challenge_selector: String(verification.challenge_selector || "").trim(),
        challenge_success_selector: String(verification.challenge_success_selector || "").trim(),
        challenge_token_selector: String(verification.challenge_token_selector || "").trim(),
      },
      browser_spa: {
        local_token_key: String(browserSPA.local_token_key || "").trim(),
        session_token_key: String(browserSPA.session_token_key || "").trim(),
        user_id_key: String(browserSPA.user_id_key || "").trim(),
        user_json_key: String(browserSPA.user_json_key || "").trim(),
      },
      login_selectors: {
        username: String(loginSelectors.username || "").trim(),
        password: String(loginSelectors.password || "").trim(),
        otp: String(loginSelectors.otp || "").trim(),
        submit: String(loginSelectors.submit || "").trim(),
      },
    };
  }

  function hasAdvancedAccountConfig(cfg) {
    const c = normalizeAccountConfig(cfg);
    return Boolean(
      c.verification.response_url ||
      c.verification.response_success_key ||
      c.verification.success_selector ||
      c.verification.already_selector ||
      c.verification.challenge_selector ||
      c.verification.challenge_success_selector ||
      c.verification.challenge_token_selector ||
      c.browser_spa.local_token_key ||
      c.browser_spa.session_token_key ||
      c.browser_spa.user_id_key ||
      c.browser_spa.user_json_key ||
      c.login_selectors.username ||
      c.login_selectors.password ||
      c.login_selectors.otp ||
      c.login_selectors.submit
    );
  }

  function secretPlaceholder(secretKey, configuredSecrets, fallback = "") {
    if (configuredSecrets && configuredSecrets[secretKey]) {
      return "已配置（留空保留原值）";
    }
    return fallback;
  }

  function buildAccountPayload(fields, capabilities) {
    const siteType = String(fields.site_type || "newapi").trim();
    const authMode = String(fields.auth_mode || "token").trim();
    const site = getSiteCapabilities(capabilities, siteType);
    const authSpec = getAuthModeCapabilities(capabilities, siteType, authMode);
    const checkInMode = resolveCheckInMode(capabilities, siteType, authMode, String(fields.checkin_mode || "api").trim());

    const secrets = {};
    const secretFields = Array.isArray(authSpec.secret_fields) ? authSpec.secret_fields : [];
    for (const key of secretFields) {
      const value = String(fields[key] || "").trim();
      if (value) secrets[key] = value;
    }

    const browserSPA = {
      local_token_key: String(fields.spa_local_token_key || "").trim(),
      session_token_key: String(fields.spa_session_token_key || "").trim(),
      user_id_key: String(fields.spa_user_id_key || "").trim(),
      user_json_key: String(fields.spa_user_json_key || "").trim(),
    };

    const config = {
      user_id: shouldShowUserID(capabilities, siteType, browserSPA) ? String(fields.user_id || "").trim() : "",
      oauth_provider: authMode === "oauth" ? String(fields.oauth_provider || "github").trim().toLowerCase() : "",
      checkin: {
        api_path: site.supports_custom_api_path ? String(fields.checkin_api_path || "").trim() : "",
        page_path: checkInMode === "browser_action" ? String(fields.checkin_page_path || "").trim() : "",
      },
      verification: {
        auto_verify: Boolean(fields.verification_auto_verify),
        response_url: String(fields.verification_response_url || "").trim(),
        response_success_key: String(fields.verification_response_success_key || "").trim(),
        success_selector: String(fields.verification_success_selector || "").trim(),
        already_selector: String(fields.verification_already_selector || "").trim(),
        challenge_selector: String(fields.verification_challenge_selector || "").trim(),
        challenge_success_selector: String(fields.verification_challenge_success_selector || "").trim(),
        challenge_token_selector: String(fields.verification_challenge_token_selector || "").trim(),
      },
      browser_spa: browserSPA,
      login_selectors: {
        username: String(fields.login_username_selector || "").trim(),
        password: String(fields.login_password_selector || "").trim(),
        otp: String(fields.login_otp_selector || "").trim(),
        submit: String(fields.login_submit_selector || "").trim(),
      },
    };

    return {
      name: String(fields.name || "").trim(),
      site_type: siteType,
      base_url: String(fields.base_url || "").trim(),
      enabled: Boolean(fields.enabled),
      auth_mode: authMode,
      checkin_mode: checkInMode,
      checkin_at: String(fields.checkin_at || "").trim(),
      jitter_minutes: Number(fields.jitter_minutes),
      timezone: String(fields.timezone || "").trim(),
      proxy_id: Number(fields.proxy_id || 0),
      secrets,
      config,
    };
  }

  return {
    DEFAULT_ACCOUNT_CAPABILITIES,
    getSiteCapabilities,
    getAuthModeCapabilities,
    allowedCheckInModes,
    resolveCheckInMode,
    defaultPagePath,
    shouldShowUserID,
    normalizeAccountConfig,
    hasAdvancedAccountConfig,
    secretPlaceholder,
    buildAccountPayload,
  };
})();

if (typeof module !== "undefined") module.exports = AccountEditor;
