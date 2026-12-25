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
