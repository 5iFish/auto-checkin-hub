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
        page_path_presets: ["/console", "/console/topup"],
        builtin_api_paths: ["/api/user/checkin"],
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
        page_path_presets: ["/dashboard", "/redeem", "/custom/claim", "/custom/daily-checkin"],
        builtin_api_paths: ["/api/v1/user/checkin", "/api/v1/checkin", "/api/v1/users/checkin", "/api/user/checkin"],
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

  function pagePathPresets(capabilities, siteType, probeResult = null) {
    if (probeResult && probeResult.site_type === siteType && Array.isArray(probeResult.recommendations?.page_path_presets) && probeResult.recommendations.page_path_presets.length) {
      return [...probeResult.recommendations.page_path_presets];
    }
    const site = getSiteCapabilities(capabilities, siteType);
    if (Array.isArray(site.page_path_presets) && site.page_path_presets.length) {
      return [...site.page_path_presets];
    }
    return siteType === "sub2api"
      ? ["/dashboard", "/redeem", "/custom/claim", "/custom/daily-checkin"]
      : ["/console", "/console/topup"];
  }

  function builtinAPIPaths(capabilities, siteType, probeResult = null) {
    if (probeResult && probeResult.site_type === siteType && Array.isArray(probeResult.recommendations?.builtin_api_paths) && probeResult.recommendations.builtin_api_paths.length) {
      return [...probeResult.recommendations.builtin_api_paths];
    }
    const site = getSiteCapabilities(capabilities, siteType);
    if (Array.isArray(site.builtin_api_paths) && site.builtin_api_paths.length) {
      return [...site.builtin_api_paths];
    }
    return siteType === "sub2api"
      ? ["/api/v1/user/checkin", "/api/v1/checkin", "/api/v1/users/checkin", "/api/user/checkin"]
      : ["/api/user/checkin"];
  }

  function suggestAccountName(baseURL) {
    const raw = String(baseURL || "").trim();
    if (!raw) return "";
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
      const host = String(parsed.hostname || "").trim().replace(/^www\./i, "");
      return host.slice(0, 100);
    } catch {
      return "";
    }
  }

  function authModeGuidance(siteType, authMode, probeResult = null) {
    const matchedProbe = probeResult && (!probeResult.site_type || probeResult.site_type === siteType) ? probeResult : null;
    const oauthProviders = Array.isArray(matchedProbe?.capabilities?.oauth_providers)
      ? matchedProbe.capabilities.oauth_providers
      : [];
    const formatOAuth = (list) => list.map((p) => (p === "github" ? "GitHub" : p === "linuxdo" ? "LinuxDO" : p)).join(" / ");
    switch (authMode) {
      case "token":
        return siteType === "sub2api"
          ? "推荐使用访问令牌或 Refresh Token，稳定免登录并支持自动续期。"
          : "推荐使用 PAT / 访问令牌，免登录且最稳定；用户 ID 可留空由接口自动识别。";
      case "password":
        return siteType === "sub2api"
          ? "使用站点邮箱与密码登录（支持可选 2FA TOTP 密钥），遇到人机验证建议开启自动过检。"
          : "使用站点账号与密码登录，适合未提供 PAT 的站点；遇到人机验证建议开启自动过检。";
      case "cookie":
        return siteType === "sub2api"
          ? "适合直接复用已登录的浏览器会话 Cookie，搭配页面签到更稳妥。"
          : "适合复用浏览器会话 Cookie；若使用「登录即签到」则需提供 new_api_refresh。";
      case "oauth":
        if (oauthProviders.length > 0) {
          return `已探测到当前站点支持 OAuth：${formatOAuth(oauthProviders)}，可填第三方 Cookie 或账号密码。`;
        }
        if (matchedProbe?.capabilities && matchedProbe.capabilities.oauth === false) {
          return "当前探测未发现站点开启 OAuth，请确认站点支持或改用 Token / 账号密码。";
        }
        return "适合通过 GitHub / LinuxDO 第三方会话登录，可填 OAuth Cookie 或第三方账号密码。";
      default:
        return "";
    }
  }

  const SPA_KEY_ERROR_MESSAGE = "此处填写 localStorage/sessionStorage 键名，请勿粘贴明文令牌或 JSON";

  function hasControlChar(value) {
    for (let i = 0; i < value.length; i += 1) {
      const code = value.charCodeAt(i);
      if (code < 0x20 || code === 0x7f) return true;
    }
    return false;
  }

  function looksLikeJWT(value) {
    if (!value.startsWith("eyJ")) return false;
    const parts = value.split(".");
    return parts.length === 3 && parts.every((part) => part.length > 0);
  }

  function validateBrowserSPAKey(raw) {
    const value = String(raw || "").trim();
    if (!value) return { valid: true, message: "" };
    const lower = value.toLowerCase();
    if (
      hasControlChar(value) ||
      /\s/.test(value) ||
      lower.startsWith("bearer ") ||
      lower.startsWith("bearer:") ||
      lower.startsWith("sk-") ||
      value.startsWith("{") ||
      value.startsWith("[") ||
      value.endsWith("}") ||
      looksLikeJWT(value)
    ) {
      return { valid: false, message: SPA_KEY_ERROR_MESSAGE };
    }
    if (value.length > 128) {
      return { valid: false, message: "存储键名长度不能超过 128 字符" };
    }
    return { valid: true, message: "" };
  }

  function validateRelativePath(raw) {
    const path = String(raw || "").trim();
    if (!path) return true;
    if (!path.startsWith("/") || path.startsWith("//") || path.includes("\\") || path.includes("#") || hasControlChar(path)) {
      return false;
    }
    try {
      const parsed = new URL(path, "https://relative.invalid");
      if (parsed.origin !== "https://relative.invalid") return false;
      const decodedPath = decodeURIComponent(parsed.pathname);
      if (!decodedPath.startsWith("/") || decodedPath.startsWith("//") || decodedPath.includes("..") || decodedPath.includes("//") || decodedPath.includes("\\")) {
        return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  function validatePagePath(raw) {
    const path = String(raw || "").trim();
    if (!path) return true;
    if (!path.startsWith("/") || path.startsWith("//") || path.includes("\\") || hasControlChar(path)) {
      return false;
    }
    const hashIdx = path.indexOf("#");
    const beforeHash = hashIdx >= 0 ? path.slice(0, hashIdx) : path;
    if (!validateRelativePath(beforeHash)) return false;
    if (hashIdx >= 0) {
      const rawFrag = path.slice(hashIdx + 1);
      if (!rawFrag || !rawFrag.startsWith("/") || rawFrag.startsWith("//") || rawFrag.includes("\\") || hasControlChar(rawFrag)) {
        return false;
      }
      let decodedFrag = rawFrag;
      try {
        decodedFrag = decodeURIComponent(rawFrag);
      } catch {
        return false;
      }
      if (!decodedFrag.startsWith("/") || decodedFrag.startsWith("//") || decodedFrag.includes("..") || decodedFrag.includes("\\") || hasControlChar(decodedFrag)) {
        return false;
      }
      const fragPath = decodedFrag.split("?")[0];
      if (fragPath.includes("//")) return false;
    }
    return true;
  }

  function extractRelativePathFromInput(rawInput, baseURL, { allowHash = false } = {}) {
    const trimmed = String(rawInput || "").trim();
    if (!trimmed || !/^https?:\/\//i.test(trimmed)) {
      return { changed: false, value: trimmed, error: "", warning: "", crossOrigin: false, suggestedBaseURL: "" };
    }
    let target;
    try {
      target = new URL(trimmed);
    } catch {
      return {
        changed: false,
        value: trimmed,
        error: "粘贴的链接格式无效，请填写以 / 开头的站内路径",
        warning: "",
        crossOrigin: false,
        suggestedBaseURL: "",
      };
    }
    const baseTrimmed = String(baseURL || "").trim();
    let suggestedBaseURL = "";
    if (baseTrimmed) {
      try {
        const base = new URL(baseTrimmed);
        if (base.origin.toLowerCase() !== target.origin.toLowerCase()) {
          return {
            changed: false,
            value: trimmed,
            error: "",
            warning: `粘贴的链接域名（${target.host}）与站点地址不同源，未自动替换，请确认站点地址或手动输入站内路径`,
            crossOrigin: true,
            suggestedBaseURL: "",
          };
        }
      } catch {
        suggestedBaseURL = target.origin;
      }
    } else {
      suggestedBaseURL = target.origin;
    }

    const baseRel = (target.pathname || "/") + (target.search || "");
    const hashIndex = trimmed.indexOf("#");
    if (hashIndex >= 0) {
      if (!allowHash) {
        return {
          changed: false,
          value: trimmed,
          error: "API 路径不支持 # 片段，请填写纯接口路径（如 /api/v1/user/checkin）",
          warning: "",
          crossOrigin: false,
          suggestedBaseURL,
        };
      }
      const rawHash = trimmed.slice(hashIndex);
      const candidate = baseRel + rawHash;
      if (!validatePagePath(candidate)) {
        return {
          changed: false,
          value: trimmed,
          error: "页面路径中的 # 片段仅支持以 #/ 开头的合法 SPA hash 路由（如 /#/dashboard）",
          warning: "",
          crossOrigin: false,
          suggestedBaseURL,
        };
      }
      return { changed: true, value: candidate, error: "", warning: "", crossOrigin: false, suggestedBaseURL };
    }

    const valid = allowHash ? validatePagePath(baseRel) : validateRelativePath(baseRel);
    if (!valid) {
      return {
        changed: false,
        value: trimmed,
        error: allowHash ? "提取的页面路径不合法，请手动填写以 / 开头的站内路径" : "提取的 API 路径不合法，请手动填写以 / 开头的接口路径",
        warning: "",
        crossOrigin: false,
        suggestedBaseURL,
      };
    }
    return { changed: true, value: baseRel, error: "", warning: "", crossOrigin: false, suggestedBaseURL };
  }

  function planProbeRecommendations(probeResult, currentFields = {}, options = {}) {
    const isEditing = Boolean(options.isEditing);
    const forceApply = Boolean(options.forceApply);
    const modified = options.modifiedFields instanceof Set ? options.modifiedFields : new Set(options.modifiedFields || []);
    const patch = {};
    const appliedLabels = [];
    if (!probeResult || typeof probeResult !== "object") {
      return { patch, appliedLabels };
    }
    const rec = probeResult.recommendations || {};
    if (isEditing && !forceApply) {
      return { patch, appliedLabels };
    }
    if (probeResult.site_type && (forceApply || !modified.has("site_type"))) {
      patch.site_type = probeResult.site_type;
      appliedLabels.push(`站点类型：${probeResult.site_type === "sub2api" ? "Sub2API" : "NewAPI"}`);
    }
    if (rec.checkin_mode && (forceApply || !modified.has("checkin_mode"))) {
      patch.checkin_mode = rec.checkin_mode;
      appliedLabels.push(`签到模式：${rec.checkin_mode === "api" ? "标准接口签到" : "页面签到"}`);
    }
    if (rec.auto_verify === true && (forceApply || !modified.has("verification_auto_verify"))) {
      patch.verification_auto_verify = true;
      appliedLabels.push("已开启自动过检");
    }
    if (rec.oauth_provider && (forceApply || !modified.has("oauth_provider"))) {
      patch.oauth_provider = rec.oauth_provider;
      appliedLabels.push(`OAuth：${rec.oauth_provider}`);
    }
    if (rec.checkin_mode === "browser_action" && rec.default_page_path) {
      const curPath = String(currentFields.checkin_page_path || "").trim();
      if (!curPath || currentFields.page_path_auto_default || forceApply) {
        patch.checkin_page_path = rec.default_page_path;
      }
    }
    if (!String(currentFields.name || "").trim() && currentFields.base_url) {
      const suggested = suggestAccountName(currentFields.base_url);
      if (suggested) patch.name = suggested;
    }
    return { patch, appliedLabels };
  }

  function isCustomSchedule(currentSchedule, globalSchedule) {
    const def = globalSchedule || DEFAULT_ACCOUNT_CAPABILITIES.default_schedule;
    const curAt = String(currentSchedule?.checkin_at || "").trim();
    const curJitter = Number(currentSchedule?.jitter_minutes);
    const curTz = String(currentSchedule?.timezone || "").trim();
    const defAt = String(def.checkin_at || "").trim();
    const defJitter = Number(def.jitter_minutes);
    const defTz = String(def.timezone || "").trim();
    if (curAt && curAt !== defAt) return true;
    if (!Number.isNaN(curJitter) && !Number.isNaN(defJitter) && curJitter !== defJitter) return true;
    if (curTz && curTz !== defTz) return true;
    return false;
  }

  function formatScheduleSummary(currentSchedule, globalSchedule) {
    const def = globalSchedule || DEFAULT_ACCOUNT_CAPABILITIES.default_schedule;
    const at = String(currentSchedule?.checkin_at || def.checkin_at || "09:00").trim();
    const rawJitter = currentSchedule?.jitter_minutes;
    const jitter = rawJitter === "" || rawJitter === undefined || rawJitter === null || Number.isNaN(Number(rawJitter))
      ? Number(def.jitter_minutes ?? 10)
      : Number(rawJitter);
    const tz = String(currentSchedule?.timezone || def.timezone || "Asia/Shanghai").trim();
    const custom = isCustomSchedule({ checkin_at: at, jitter_minutes: jitter, timezone: tz }, def);
    const prefix = custom ? "已自定义" : "默认跟随全局";
    return `自定义排程（${prefix}：${at} · 随机 0-${jitter} 分钟 · ${tz}）`;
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
    SPA_KEY_ERROR_MESSAGE,
    getSiteCapabilities,
    getAuthModeCapabilities,
    allowedCheckInModes,
    resolveCheckInMode,
    defaultPagePath,
    pagePathPresets,
    builtinAPIPaths,
    suggestAccountName,
    authModeGuidance,
    validateBrowserSPAKey,
    validateRelativePath,
    validatePagePath,
    extractRelativePathFromInput,
    planProbeRecommendations,
    isCustomSchedule,
    formatScheduleSummary,
    shouldShowUserID,
    normalizeAccountConfig,
    hasAdvancedAccountConfig,
    secretPlaceholder,
    buildAccountPayload,
  };
})();

if (typeof module !== "undefined") module.exports = AccountEditor;
