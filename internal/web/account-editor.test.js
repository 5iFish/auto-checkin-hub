"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const AccountEditor = require("./static/account-editor.js");

test("capability matrix enforces valid check-in modes and auto-fallback", () => {
  assert.deepEqual(AccountEditor.allowedCheckInModes(null, "newapi", "token"), ["api", "browser_action"]);
  assert.equal(AccountEditor.resolveCheckInMode(null, "newapi", "token", "login"), "api");
  assert.equal(AccountEditor.resolveCheckInMode(null, "newapi", "token", "browser_action"), "browser_action");

  assert.deepEqual(AccountEditor.allowedCheckInModes(null, "sub2api", "cookie"), ["api", "browser_action"]);
  assert.equal(AccountEditor.resolveCheckInMode(null, "sub2api", "cookie", "login"), "api");

  assert.deepEqual(AccountEditor.allowedCheckInModes(null, "newapi", "cookie"), ["api", "login", "browser_action"]);
  assert.equal(AccountEditor.resolveCheckInMode(null, "newapi", "cookie", "login"), "login");

  assert.equal(AccountEditor.defaultPagePath(null, "newapi"), "/console");
  assert.equal(AccountEditor.defaultPagePath(null, "sub2api"), "/dashboard");
});

test("user_id field is shown across all NewAPI auth modes and dynamically for Sub2API SPA user keys", () => {
  for (const authMode of ["token", "password", "cookie", "oauth"]) {
    assert.equal(AccountEditor.shouldShowUserID(null, "newapi", {}), true, `newapi ${authMode} must show user_id`);
  }
  assert.equal(AccountEditor.shouldShowUserID(null, "sub2api", {}), false);
  assert.equal(AccountEditor.shouldShowUserID(null, "sub2api", { user_id_key: "uid" }), true);
  assert.equal(AccountEditor.shouldShowUserID(null, "sub2api", { user_json_key: "auth_user" }), true);
});

test("buildAccountPayload outputs tripartite secrets and config with boolean auto_verify and direct clearing", () => {
  const payload = AccountEditor.buildAccountPayload({
    name: "Sub2 SPA",
    site_type: "sub2api",
    base_url: "https://sub2.example.test",
    enabled: true,
    auth_mode: "password",
    checkin_mode: "browser_action",
    checkin_at: "08:30",
    jitter_minutes: "15",
    timezone: "Asia/Shanghai",
    proxy_id: "2",
    username: "alice@example.test",
    password: "pw",
    totp_secret: "JBSWY3DPEHPK3PXP",
    access_token: "ignored-in-password-mode",
    user_id: "88",
    checkin_api_path: "/api/v1/custom",
    checkin_page_path: "/claim",
    verification_auto_verify: true,
    verification_response_url: "/api/v1/claim-ok",
    verification_response_success_key: "ok",
    verification_success_selector: ".signed",
    verification_already_selector: ".already",
    verification_challenge_selector: ".cf-box",
    verification_challenge_success_selector: ".cf-ok",
    verification_challenge_token_selector: "input[name=cf]",
    spa_local_token_key: "auth_token",
    spa_session_token_key: "sess_tok",
    spa_user_id_key: "uid",
    spa_user_json_key: "auth_user",
    login_username_selector: "#email",
    login_password_selector: "#pw",
    login_otp_selector: "#otp",
    login_submit_selector: "button[type=submit]",
  });

  assert.deepEqual(payload.secrets, {
    username: "alice@example.test",
    password: "pw",
    totp_secret: "JBSWY3DPEHPK3PXP",
  });
  assert.equal(payload.config.user_id, "88");
  assert.equal(payload.config.checkin.api_path, "/api/v1/custom");
  assert.equal(payload.config.checkin.page_path, "/claim");
  assert.equal(payload.config.verification.auto_verify, true);
  assert.equal(payload.config.verification.challenge_selector, ".cf-box");
  assert.equal(payload.config.verification.challenge_token_selector, "input[name=cf]");
  assert.equal(payload.config.login_selectors.username, "#email");
  assert.equal(payload.config.login_selectors.otp, "#otp");

  // Clearing optional fields produces empty strings / false directly in config
  const cleared = AccountEditor.buildAccountPayload({
    name: "Sub2 SPA",
    site_type: "sub2api",
    base_url: "https://sub2.example.test",
    enabled: true,
    auth_mode: "password",
    checkin_mode: "browser_action",
    checkin_at: "08:30",
    jitter_minutes: "15",
    timezone: "Asia/Shanghai",
    proxy_id: "0",
    user_id: "88",
    verification_auto_verify: false,
  });
  assert.deepEqual(cleared.secrets, {});
  assert.equal(cleared.config.user_id, "", "sub2api without SPA user keys should clear user_id");
  assert.equal(cleared.config.verification.auto_verify, false);
  assert.equal(cleared.config.verification.response_url, "");
  assert.equal(cleared.config.login_selectors.username, "");
});

test("secretPlaceholder displays configured hint without revealing secret value", () => {
  assert.equal(
    AccountEditor.secretPlaceholder("access_token", { access_token: true }, "输入令牌"),
    "已配置（留空保留原值）"
  );
  assert.equal(
    AccountEditor.secretPlaceholder("access_token", { access_token: false }, "输入令牌"),
    "输入令牌"
  );
});

test("pagePathPresets, builtinAPIPaths, suggestAccountName, and authModeGuidance work per site type", () => {
  assert.deepEqual(AccountEditor.pagePathPresets(null, "newapi"), ["/console", "/console/topup"]);
  assert.deepEqual(AccountEditor.pagePathPresets(null, "sub2api"), ["/dashboard", "/redeem", "/custom/claim", "/custom/daily-checkin"]);
  assert.deepEqual(AccountEditor.builtinAPIPaths(null, "newapi"), ["/api/user/checkin"]);
  assert.deepEqual(AccountEditor.builtinAPIPaths(null, "sub2api"), [
    "/api/v1/user/checkin",
    "/api/v1/checkin",
    "/api/v1/users/checkin",
    "/api/user/checkin",
  ]);

  assert.equal(AccountEditor.suggestAccountName("https://www.example.com/console"), "example.com");
  assert.equal(AccountEditor.suggestAccountName("https://API.Sub2.org:8443/"), "api.sub2.org");
  assert.equal(AccountEditor.suggestAccountName("not-a-url"), "");

  assert.match(AccountEditor.authModeGuidance("newapi", "token"), /PAT/);
  assert.match(AccountEditor.authModeGuidance("sub2api", "token"), /Refresh Token/);
  assert.match(
    AccountEditor.authModeGuidance("sub2api", "oauth", {
      site_type: "sub2api",
      capabilities: { oauth: true, oauth_providers: ["github", "linuxdo"] },
    }),
    /GitHub \/ LinuxDO/
  );
});

test("extractRelativePathFromInput handles same-origin URLs, SPA hash routes, api_path hash rejection, and cross-origin warning", () => {
  // Same-origin standard path + query
  const std = AccountEditor.extractRelativePathFromInput(
    "https://site.example.test/custom/claim?tab=1",
    "https://site.example.test",
    { allowHash: true }
  );
  assert.equal(std.changed, true);
  assert.equal(std.value, "/custom/claim?tab=1");
  assert.equal(std.error, "");
  assert.equal(std.warning, "");

  // Same-origin SPA hash routes preserved for page_path
  const hash1 = AccountEditor.extractRelativePathFromInput(
    "https://site.example.test/#/dashboard",
    "https://site.example.test",
    { allowHash: true }
  );
  assert.equal(hash1.changed, true);
  assert.equal(hash1.value, "/#/dashboard");

  const hash2 = AccountEditor.extractRelativePathFromInput(
    "https://site.example.test/app/#/checkin?daily=1",
    "https://site.example.test",
    { allowHash: true }
  );
  assert.equal(hash2.changed, true);
  assert.equal(hash2.value, "/app/#/checkin?daily=1");

  // Invalid hash rejected for page_path
  for (const badHashURL of [
    "https://site.example.test/#",
    "https://site.example.test/#//evil.com",
    "https://site.example.test/#javascript:alert(1)",
  ]) {
    const res = AccountEditor.extractRelativePathFromInput(badHashURL, "https://site.example.test", { allowHash: true });
    assert.equal(res.changed, false, `must not accept ${badHashURL}`);
    assert.ok(res.error, `expected error for ${badHashURL}`);
  }

  // api_path strictly rejects #
  const apiHash = AccountEditor.extractRelativePathFromInput(
    "https://site.example.test/api/v1/checkin#/x",
    "https://site.example.test",
    { allowHash: false }
  );
  assert.equal(apiHash.changed, false);
  assert.match(apiHash.error, /不支持 #/);

  // Cross-origin emits warning and does NOT silently replace
  const cross = AccountEditor.extractRelativePathFromInput(
    "https://other.example.test/#/dashboard",
    "https://site.example.test",
    { allowHash: true }
  );
  assert.equal(cross.changed, false);
  assert.equal(cross.crossOrigin, true);
  assert.equal(cross.value, "https://other.example.test/#/dashboard");
  assert.match(cross.warning, /不同源/);

  // Empty base_url extracts path and suggests base_url origin
  const noBase = AccountEditor.extractRelativePathFromInput(
    "https://fresh.example.test/#/welfare",
    "",
    { allowHash: true }
  );
  assert.equal(noBase.changed, true);
  assert.equal(noBase.value, "/#/welfare");
  assert.equal(noBase.suggestedBaseURL, "https://fresh.example.test");
});

test("validateBrowserSPAKey rejects JWTs, Bearer prefixes, JSON objects, sk- keys, and whitespace", () => {
  for (const valid of ["", "auth_token", "gy_tok", "user_id", "auth.user", "sub2:token"]) {
    assert.equal(AccountEditor.validateBrowserSPAKey(valid).valid, true, `expected valid key: ${valid}`);
  }
  for (const invalid of [
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.signature",
    "Bearer my-token",
    '{"id":1,"token":"abc"}',
    "[1,2,3]",
    "sk-abcdef123456",
    "auth token",
  ]) {
    const res = AccountEditor.validateBrowserSPAKey(invalid);
    assert.equal(res.valid, false, `expected invalid key: ${invalid}`);
    assert.equal(res.message, AccountEditor.SPA_KEY_ERROR_MESSAGE);
  }
});

test("planProbeRecommendations auto-applies in create mode while respecting manual edits, and never auto-overwrites in edit mode", () => {
  const probe = {
    site_type: "sub2api",
    detected_auto: true,
    capabilities: { check_in: false, turnstile: true, oauth: true, oauth_providers: ["linuxdo"] },
    recommendations: {
      checkin_mode: "browser_action",
      oauth_provider: "linuxdo",
      auto_verify: true,
      default_page_path: "/dashboard",
      page_path_presets: ["/dashboard", "/redeem", "/custom/claim", "/custom/daily-checkin"],
      builtin_api_paths: ["/api/v1/user/checkin", "/api/v1/checkin", "/api/v1/users/checkin", "/api/user/checkin"],
      notes: ["已自动识别为 Sub2API 站点"],
    },
  };

  // Create mode: auto-applies untouched fields and suggests name from base_url
  const createPlan = AccountEditor.planProbeRecommendations(
    probe,
    { name: "", base_url: "https://www.my-sub2.test", checkin_page_path: "", page_path_auto_default: true },
    { isEditing: false, modifiedFields: new Set() }
  );
  assert.equal(createPlan.patch.site_type, "sub2api");
  assert.equal(createPlan.patch.checkin_mode, "browser_action");
  assert.equal(createPlan.patch.verification_auto_verify, true);
  assert.equal(createPlan.patch.oauth_provider, "linuxdo");
  assert.equal(createPlan.patch.checkin_page_path, "/dashboard");
  assert.equal(createPlan.patch.name, "my-sub2.test");

  // Create mode with user-modified checkin_mode & site_type: does not overwrite those fields
  const partialPlan = AccountEditor.planProbeRecommendations(
    probe,
    { name: "My Custom Name", base_url: "https://www.my-sub2.test", checkin_page_path: "/custom/claim", page_path_auto_default: false },
    { isEditing: false, modifiedFields: new Set(["site_type", "checkin_mode"]) }
  );
  assert.equal("site_type" in partialPlan.patch, false);
  assert.equal("checkin_mode" in partialPlan.patch, false);
  assert.equal("name" in partialPlan.patch, false);
  assert.equal("checkin_page_path" in partialPlan.patch, false);
  assert.equal(partialPlan.patch.verification_auto_verify, true);

  // Edit mode: no automatic overwrite unless forceApply=true
  const editAutoPlan = AccountEditor.planProbeRecommendations(probe, {}, { isEditing: true, modifiedFields: new Set() });
  assert.deepEqual(editAutoPlan.patch, {});

  const editForcePlan = AccountEditor.planProbeRecommendations(probe, {}, { isEditing: true, forceApply: true });
  assert.equal(editForcePlan.patch.site_type, "sub2api");
  assert.equal(editForcePlan.patch.checkin_mode, "browser_action");
  assert.equal(editForcePlan.patch.verification_auto_verify, true);
});

test("schedule summary and custom detection drive default collapse and edit expansion", () => {
  const globalSchedule = { checkin_at: "08:30", jitter_minutes: 30, timezone: "Asia/Shanghai" };
  assert.equal(AccountEditor.isCustomSchedule({ checkin_at: "08:30", jitter_minutes: 30, timezone: "Asia/Shanghai" }, globalSchedule), false);
  assert.equal(
    AccountEditor.formatScheduleSummary({ checkin_at: "08:30", jitter_minutes: 30, timezone: "Asia/Shanghai" }, globalSchedule),
    "自定义排程（默认跟随全局：08:30 · 随机 0-30 分钟 · Asia/Shanghai）"
  );

  assert.equal(AccountEditor.isCustomSchedule({ checkin_at: "09:15", jitter_minutes: 30, timezone: "Asia/Shanghai" }, globalSchedule), true);
  assert.equal(AccountEditor.isCustomSchedule({ checkin_at: "08:30", jitter_minutes: 10, timezone: "Asia/Shanghai" }, globalSchedule), true);
  assert.equal(AccountEditor.isCustomSchedule({ checkin_at: "08:30", jitter_minutes: 30, timezone: "UTC" }, globalSchedule), true);
  assert.equal(
    AccountEditor.formatScheduleSummary({ checkin_at: "09:15", jitter_minutes: 10, timezone: "Asia/Shanghai" }, globalSchedule),
    "自定义排程（已自定义：09:15 · 随机 0-10 分钟 · Asia/Shanghai）"
  );
});

test("account editor UI integration: auto-probe, presets, SPA key block, schedule fold, and save-and-test loop", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const staticDir = path.join(__dirname, "static");
  const accountFormatSrc = fs.readFileSync(path.join(staticDir, "account-format.js"), "utf8");
  const accountEditorSrc = fs.readFileSync(path.join(staticDir, "account-editor.js"), "utf8");
  const dialogsSrc = fs.readFileSync(path.join(staticDir, "dialogs.js"), "utf8");
  const appSrc = fs.readFileSync(path.join(staticDir, "app.js"), "utf8");

  function makeNode(tag = "div", props = {}) {
    const node = {
      tagName: String(tag).toUpperCase(),
      id: "",
      name: "",
      type: "",
      className: "",
      textContent: "",
      value: "",
      placeholder: "",
      hidden: false,
      disabled: false,
      open: false,
      checked: false,
      required: false,
      willValidate: false,
      tabIndex: 0,
      scrollTop: 0,
      isConnected: true,
      dataset: {},
      style: { setProperty() {}, removeProperty() {} },
      attrs: new Map(),
      listeners: new Map(),
      children: [],
      parentElement: null,
      options: [],
      validity: { valid: true, badInput: false, stepMismatch: false, typeMismatch: false, rangeUnderflow: false, rangeOverflow: false, patternMismatch: false },
      classList: {
        add(...names) {
          const set = new Set(String(node.className || "").split(/\s+/).filter(Boolean));
          for (const n of names) set.add(n);
          node.className = [...set].join(" ");
        },
        remove(...names) {
          const set = new Set(String(node.className || "").split(/\s+/).filter(Boolean));
          for (const n of names) set.delete(n);
          node.className = [...set].join(" ");
        },
        toggle(name, force) {
          const set = new Set(String(node.className || "").split(/\s+/).filter(Boolean));
          const on = force === undefined ? !set.has(name) : Boolean(force);
          if (on) set.add(name); else set.delete(name);
          node.className = [...set].join(" ");
          return on;
        },
      },
      setAttribute(k, v) {
        this.attrs.set(k, String(v));
        if (k === "id") this.id = String(v);
        if (k === "class") this.className = String(v);
      },
      getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; },
      hasAttribute(k) { return this.attrs.has(k); },
      removeAttribute(k) { this.attrs.delete(k); },
      contains(other) { return other === this || this.children.some((c) => c.contains(other)); },
      prepend(...items) {
        for (const item of [...items].reverse()) {
          if (item && typeof item === "object") { item.parentElement = this; this.children.unshift(item); }
        }
      },
      append(...items) {
        for (const item of items) {
          if (item && typeof item === "object") { item.parentElement = this; this.children.push(item); }
        }
      },
      remove() {
        if (this.parentElement) {
          this.parentElement.children = this.parentElement.children.filter((c) => c !== this);
        }
      },
      replaceChildren(...items) {
        this.children = [];
        this.append(...items);
      },
      closest(sel) {
        for (let cur = this; cur; cur = cur.parentElement) {
          if (sel === "[hidden]" && cur.hidden) return cur;
          if (sel === ".field" && cur.className.split(/\s+/).includes("field")) return cur;
          if (sel === "dialog" && cur.tagName === "DIALOG") return cur;
        }
        return null;
      },
      scrollIntoView() {},
      focus() {},
      showModal() { this.open = true; },
      close() { this.open = false; this.dispatchEvent({ type: "close" }); },
      reset() {},
      addEventListener(type, fn, opts = {}) {
        const list = this.listeners.get(type) || [];
        list.push({ fn, once: Boolean(opts?.once) });
        this.listeners.set(type, list);
      },
      dispatchEvent(ev) {
        ev.target ||= this;
        ev.currentTarget = this;
        const list = [...(this.listeners.get(ev.type) || [])];
        for (const entry of list) {
          entry.fn(ev);
          if (entry.once) {
            this.listeners.set(ev.type, (this.listeners.get(ev.type) || []).filter((item) => item !== entry));
          }
        }
      },
      click() { this.dispatchEvent({ type: "click", preventDefault() {} }); },
      getBoundingClientRect() { return { left: 0, top: 0, right: 20, bottom: 20, width: 20, height: 20 }; },
      querySelector(sel) {
        if (sel === ".error-message") return nodes.get("#account-form-message") || makeNode("p");
        if (sel === "span") return { textContent: this.name || "字段" };
        if (sel === 'button[type=submit]' || sel === 'button[type="submit"]') return saveBtn;
        return this.querySelectorAll(sel)[0] || null;
      },
      querySelectorAll(sel) {
        const out = [];
        const walk = (cur) => {
          for (const child of cur.children || []) {
            if (sel === ".field-warning" && child.className.split(/\s+/).includes("field-warning")) out.push(child);
            if (sel === "button[type=submit], button[data-submit-mode]" && (child.type === "submit" || child.dataset?.submitMode)) out.push(child);
            if (sel === ".page-checkin-field" && child.className.split(/\s+/).includes("page-checkin-field")) out.push(child);
            if (sel === ".custom-api-path-field" && child.className.split(/\s+/).includes("custom-api-path-field")) out.push(child);
            walk(child);
          }
        };
        walk(this);
        return out;
      },
      ...props,
    };
    return node;
  }

  const nodes = new Map();
  const getNode = (sel) => {
    if (!nodes.has(sel)) nodes.set(sel, makeNode(sel.includes("dialog") ? "dialog" : "div"));
    return nodes.get(sel);
  };

  const accountDialog = makeNode("dialog", { id: "account-dialog" });
  const accountForm = makeNode("form", { id: "account-form" });
  const saveBtn = makeNode("button", { type: "submit", textContent: "保存账号", dataset: { submitMode: "save" } });
  const saveAndTestBtn = makeNode("button", { id: "save-and-test-account", type: "button", textContent: "保存并立即签到测试", dataset: { submitMode: "save_and_test" } });
  const pageFieldWrap = makeNode("label", { className: "field page-checkin-field", hidden: true });
  const apiFieldWrap = makeNode("label", { className: "field custom-api-path-field", hidden: true });
  const advDetails = makeNode("details", { id: "account-advanced-config" });
  const schedDetails = makeNode("details", { id: "account-schedule-config" });
  const formFields = {};

  function addField(name, tag = "input", wrap = null, extra = {}) {
    const fieldWrap = wrap || makeNode("label", { className: "field" });
    const el = makeNode(tag, { name, form: accountForm, willValidate: true, ...extra });
    fieldWrap.append(el);
    if (!fieldWrap.parentElement) accountForm.append(fieldWrap);
    formFields[name] = el;
    return el;
  }

  for (const name of [
    "id", "name", "base_url", "checkin_at", "jitter_minutes", "timezone", "user_id",
    "access_token", "refresh_token", "username", "password", "totp_secret", "cookie",
    "refresh_cookie", "oauth_username", "oauth_password", "oauth_totp_secret", "oauth_cookie",
    "verification_response_url", "verification_response_success_key",
    "verification_success_selector", "verification_already_selector", "verification_challenge_selector",
    "verification_challenge_success_selector", "verification_challenge_token_selector",
    "login_username_selector", "login_password_selector", "login_otp_selector", "login_submit_selector",
  ]) {
    addField(name, "input");
  }
  addField("enabled", "input", null, { type: "checkbox", checked: true });
  addField("verification_auto_verify", "input", null, { type: "checkbox", checked: false });
  addField("site_type", "select", null, { value: "newapi", options: [{ value: "newapi" }, { value: "sub2api" }] });
  addField("proxy_id", "select", null, { value: "" });
  addField("auth_mode", "select", null, { value: "token" });
  addField("oauth_provider", "select", null, { value: "github" });
  addField("checkin_mode", "select", null, { value: "api", options: [{ value: "api" }, { value: "login" }, { value: "browser_action" }] });
  addField("checkin_page_path", "input", pageFieldWrap);
  addField("checkin_api_path", "input", apiFieldWrap);
  for (const spaKey of ["spa_local_token_key", "spa_session_token_key", "spa_user_id_key", "spa_user_json_key"]) {
    const wrap = makeNode("label", { className: "field" });
    advDetails.append(wrap);
    addField(spaKey, "input", wrap);
  }
  accountForm.append(advDetails, schedDetails, saveBtn, saveAndTestBtn);
  accountDialog.append(accountForm);

  const elementsList = Object.values(formFields);
  accountForm.elements = new Proxy(formFields, {
    get(target, prop) {
      if (prop === Symbol.iterator) return () => elementsList[Symbol.iterator]();
      if (prop === "length") return elementsList.length;
      if (prop === "namedItem") return (name) => target[name] || null;
      return target[prop];
    },
  });

  nodes.set("#account-dialog", accountDialog);
  nodes.set("#account-form", accountForm);
  nodes.set("#account-advanced-config", advDetails);
  nodes.set("#account-schedule-config", schedDetails);
  nodes.set("#save-and-test-account", saveAndTestBtn);
  nodes.set("#account-form-message", makeNode("p", { className: "form-message error-message" }));

  const requests = [];
  let failNextCheckin = false;
  let nextID = 100;
  const createdAccounts = [];
  const timers = [];

  const ctx = {
    console,
    Date,
    Math,
    URL,
    Headers,
    AbortController,
    FormData: class { get() { return ""; } },
    Event: class { constructor(type) { this.type = type; } },
    sessionStorage: { getItem: () => "tok", setItem() {}, removeItem() {} },
    document: {
      documentElement: makeNode("html"),
      body: makeNode("body"),
      activeElement: makeNode("button"),
      getElementById(id) {
        for (const field of Object.values(formFields)) {
          const err = field.parentElement?.children.find((c) => c.id === id);
          if (err) return err;
        }
        return null;
      },
      querySelector: getNode,
      querySelectorAll: () => [],
      createElement: (tag) => makeNode(tag),
      createElementNS: (_ns, tag) => makeNode(tag),
    },
    window: {
      innerWidth: 1280,
      innerHeight: 800,
      scrollX: 0,
      scrollY: 0,
      scrollTo() {},
      addEventListener() {},
      dispatchEvent() {},
      setTimeout(fn, delay) { const id = timers.length + 1; timers.push({ id, fn, delay }); return id; },
      clearTimeout() {},
      setInterval() { return 1; },
      clearInterval() {},
    },
    fetch: async (url, opts = {}) => {
      const method = opts.method || "GET";
      const body = opts.body ? JSON.parse(opts.body) : null;
      requests.push({ url, method, body });
      if (url === "/api/v1/health") return { ok: true, status: 200, json: async () => ({ status: "ok" }) };
      if (url === "/api/v1/settings") return { ok: true, status: 200, json: async () => ({ checkin_at: "08:30", jitter_minutes: 30, timezone: "Asia/Shanghai" }) };
      if (url === "/api/v1/system/info") return { ok: true, status: 200, json: async () => ({ version: "test", providers: ["newapi", "sub2api"], account_capabilities: AccountEditor.DEFAULT_ACCOUNT_CAPABILITIES, browser: {} }) };
      if (url === "/api/v1/preferences") return { ok: true, status: 200, json: async () => ({ auto_refresh_seconds: 0 }) };
      if (url === "/api/v1/evidence-preferences") return { ok: true, status: 200, json: async () => ({ retain_redacted_screenshots: false }) };
      if (url === "/api/v1/proxies") return { ok: true, status: 200, json: async () => ({ proxies: [] }) };
      if (url === "/api/v1/accounts" && method === "GET") return { ok: true, status: 200, json: async () => ({ accounts: createdAccounts }) };
      if (url === "/api/v1/jobs") return { ok: true, status: 200, json: async () => ({ jobs: [] }) };
      if (url === "/api/v1/browser/sessions") return { ok: true, status: 200, json: async () => [] };
      if (url.startsWith("/api/v1/usage/summary")) return { ok: true, status: 200, json: async () => ({ totals: {}, accounts: [], models: [], series: [] }) };
      if (url === "/api/v1/providers/probe") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            site_type: "sub2api",
            detected_auto: true,
            capabilities: { check_in: false, turnstile: true, oauth: true, oauth_providers: ["linuxdo"], version: "v2.5.0" },
            recommendations: {
              checkin_mode: "browser_action",
              oauth_provider: "linuxdo",
              auto_verify: true,
              default_page_path: "/dashboard",
              page_path_presets: ["/dashboard", "/redeem", "/custom/claim", "/custom/daily-checkin"],
              builtin_api_paths: ["/api/v1/user/checkin", "/api/v1/checkin", "/api/v1/users/checkin", "/api/user/checkin"],
              notes: ["已自动识别为 Sub2API 站点", "检测到 Turnstile 人机验证，建议开启「允许自动过检」"],
            },
          }),
        };
      }
      if (url === "/api/v1/accounts" && method === "POST") {
        const saved = { id: ++nextID, ...body, status: "pending" };
        createdAccounts.push(saved);
        return { ok: true, status: 201, json: async () => saved };
      }
      if (/^\/api\/v1\/accounts\/\d+\/checkin$/.test(url)) {
        if (failNextCheckin) {
          return { ok: false, status: 503, json: async () => ({ error: "check-in engine busy" }) };
        }
        const id = Number(url.match(/\/accounts\/(\d+)\//)[1]);
        return { ok: true, status: 202, json: async () => ({ id: "job-" + id, account_id: id, status: "queued" }) };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    },
  };
  ctx.setTimeout = ctx.window.setTimeout;
  ctx.clearTimeout = ctx.window.clearTimeout;
  ctx.setInterval = ctx.window.setInterval;
  ctx.clearInterval = ctx.window.clearInterval;

  vm.runInNewContext(accountFormatSrc, ctx);
  vm.runInNewContext(accountEditorSrc, ctx);
  vm.runInNewContext(dialogsSrc, ctx);
  vm.runInNewContext(appSrc, ctx);
  const flush = async () => { for (let i = 0; i < 40; i += 1) await Promise.resolve(); };
  await flush();

  // 1. Open Add Account dialog: schedule collapsed by default with global summary
  getNode("#add-account").click();
  assert.equal(schedDetails.open, false, "new account schedule details should be collapsed by default");
  assert.equal(
    getNode("#account-schedule-summary").textContent,
    "自定义排程（默认跟随全局：08:30 · 随机 0-30 分钟 · Asia/Shanghai）"
  );

  // 2. Enter base_url and click auto-probe: sends site_type="auto", applies Sub2API recommendations & presets
  formFields.base_url.value = "https://www.demo-sub2.test";
  getNode("#probe-site").click();
  await flush();

  const probeReq = requests.find((r) => r.url === "/api/v1/providers/probe");
  assert.equal(probeReq.body.site_type, "auto");
  assert.equal(formFields.site_type.value, "sub2api");
  assert.equal(formFields.checkin_mode.value, "browser_action");
  assert.equal(formFields.verification_auto_verify.checked, true);
  assert.equal(formFields.oauth_provider.value, "linuxdo");
  assert.equal(formFields.name.value, "demo-sub2.test");
  assert.equal(getNode("#site-type-badge").textContent, "已自动识别为 Sub2API");
  assert.equal(getNode("#probe-recommendations").hidden, false);

  // 3. Preset chips rendered for Sub2API; clicking /custom/claim fills input & activates chip
  const chips = getNode("#page-path-presets").children;
  assert.deepEqual(chips.map((c) => c.textContent), ["/dashboard", "/redeem", "/custom/claim", "/custom/daily-checkin"]);
  chips[2].click();
  assert.equal(formFields.checkin_page_path.value, "/custom/claim");
  assert.equal(getNode("#page-path-presets").children[2].getAttribute("aria-pressed"), "true");

  // 4. SPA storage key anti-footgun blocks submission when JWT is pasted
  formFields.access_token.value = "real-secret-token";
  formFields.spa_local_token_key.value = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig";
  saveAndTestBtn.click();
  await flush();
  assert.equal(requests.filter((r) => r.url === "/api/v1/accounts" && r.method === "POST").length, 0, "JWT in SPA key must block save");
  assert.equal(advDetails.open, true, "revealing invalid SPA key should open advanced config details");

  // Clear invalid SPA key and use SPA hash route via paste extraction
  formFields.spa_local_token_key.value = "auth_token";
  formFields.spa_local_token_key.dispatchEvent({ type: "input" });
  formFields.checkin_page_path.value = "https://www.demo-sub2.test/#/welfare?tab=1";
  formFields.checkin_page_path.dispatchEvent({ type: "blur" });
  assert.equal(formFields.checkin_page_path.value, "/#/welfare?tab=1");

  // 5. Save and test succeeds: POST /accounts -> POST /accounts/{id}/checkin
  saveAndTestBtn.click();
  await flush();
  const postAccounts = requests.filter((r) => r.url === "/api/v1/accounts" && r.method === "POST");
  assert.equal(postAccounts.length, 1);
  assert.equal(postAccounts[0].body.config.checkin.page_path, "/#/welfare?tab=1");
  const checkinReqs = requests.filter((r) => r.url === "/api/v1/accounts/101/checkin");
  assert.equal(checkinReqs.length, 1);
  assert.equal(accountDialog.open, false);

  // 6. Save succeeds but test trigger fails: closes dialog, does NOT duplicate account, shows clear notice
  getNode("#add-account").click();
  formFields.base_url.value = "https://second.example.test";
  formFields.name.value = "second";
  formFields.access_token.value = "tok-2";
  failNextCheckin = true;
  saveAndTestBtn.click();
  await flush();
  assert.equal(requests.filter((r) => r.url === "/api/v1/accounts" && r.method === "POST").length, 2);
  assert.equal(accountDialog.open, false);
  assert.match(getNode("#accounts-message").textContent, /已保存，但立即签到测试触发失败/);
});
