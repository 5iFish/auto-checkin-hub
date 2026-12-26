package web

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDashboardRefreshIntervalOptions(t *testing.T) {
	indexHTML, err := os.ReadFile(filepath.Join("static", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(indexHTML)
	for _, option := range []string{
		`<option value="0">关闭</option>`,
		`<option value="900">15 分钟</option>`,
		`<option value="1800">30 分钟</option>`,
		`<option value="3600">1 小时</option>`,
		`<option value="7200">2 小时</option>`,
	} {
		if !strings.Contains(html, option) {
			t.Fatalf("dashboard refresh select is missing %s", option)
		}
	}
	for _, removed := range []string{`<option value="30">`, `<option value="60">`, `<option value="300">`, `<option value="custom">`, `dashboard-refresh-custom`, "自定义后台同步间隔秒数"} {
		if strings.Contains(html, removed) {
			t.Fatalf("dashboard refresh select still contains removed option or input %s", removed)
		}
	}
	appJS, err := os.ReadFile(filepath.Join("static", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(appJS), "dashboard-refresh-custom") {
		t.Fatal("app.js still contains custom dashboard refresh input logic")
	}
}

func TestAccountFormExposesBrowserStorageInjectionKeys(t *testing.T) {
	indexHTML, err := os.ReadFile(filepath.Join("static", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(indexHTML)
	for _, section := range []string{
		`id="account-basic-heading"`,
		`id="account-auth-heading"`,
		`id="account-checkin-heading"`,
		`id="account-advanced-heading"`,
	} {
		if !strings.Contains(html, section) {
			t.Fatalf("account dialog missing section %s", section)
		}
	}
	if !strings.Contains(html, `name="verification_auto_verify"`) {
		t.Fatal("missing explicit verification_auto_verify checkbox")
	}
	_, details, ok := strings.Cut(html, `<details id="account-advanced-config"`)
	if !ok {
		t.Fatal("missing advanced config panel")
	}
	panel, _, ok := strings.Cut(details, "</details>")
	if !ok || !strings.Contains(panel, "页面验证、SPA 存储键与登录选择器") {
		t.Fatal("missing advanced config panel summary")
	}
	for _, key := range []string{
		"verification_response_url", "verification_response_success_key",
		"verification_success_selector", "verification_already_selector", "verification_challenge_selector",
		"verification_challenge_success_selector", "verification_challenge_token_selector",
		"spa_local_token_key", "spa_session_token_key", "spa_user_id_key", "spa_user_json_key",
		"login_username_selector", "login_password_selector", "login_otp_selector", "login_submit_selector",
	} {
		field := `name="` + key + `"`
		if strings.Count(html, field) != 1 || !strings.Contains(panel, field) {
			t.Fatalf("expected one %s inside the advanced config panel", field)
		}
	}
	if !strings.Contains(panel, `<input name="spa_user_id_key" placeholder="例如 id">`) {
		t.Fatal(`expected spa_user_id_key input placeholder to be "例如 id"`)
	}
}

func TestAppJSRunningPollingAndFetchTimeoutBehavior(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}

	appJSPath, err := filepath.Abs(filepath.Join("static", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	accountFormatJSPath, err := filepath.Abs(filepath.Join("static", "account-format.js"))
	if err != nil {
		t.Fatal(err)
	}

	script := `
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const accountFormatSrc = fs.readFileSync(process.env.ACCOUNT_FORMAT_JS_PATH, "utf8");
const accountEditorSrc = fs.readFileSync(require("path").join(require("path").dirname(process.env.APP_JS_PATH), "account-editor.js"), "utf8");
const dialogsSrc = fs.readFileSync(require("path").join(require("path").dirname(process.env.APP_JS_PATH), "dialogs.js"), "utf8");
const src = fs.readFileSync(process.env.APP_JS_PATH, "utf8");

function makeNode(tag) {
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    textContent: "",
    hidden: false,
    disabled: false,
    open: false,
    value: "",
    type: "",
    id: "",
    tabIndex: 0,
    checked: true,
    dataset: {},
    style: { setProperty() {} },
    children: [],
    listeners: new Map(),
    attrs: new Map(),
    classList: {
      add(...names) {
        const values = new Set(String(node.className || "").split(/\s+/).filter(Boolean));
        for (const name of names) values.add(name);
        node.className = [...values].join(" ");
      },
      remove(...names) {
        const values = new Set(String(node.className || "").split(/\s+/).filter(Boolean));
        for (const name of names) values.delete(name);
        node.className = [...values].join(" ");
      },
      toggle(name, force) {
        const values = new Set(String(node.className || "").split(/\s+/).filter(Boolean));
        const on = force === undefined ? !values.has(name) : Boolean(force);
        if (on) values.add(name); else values.delete(name);
        node.className = [...values].join(" ");
        return on;
      },
    },
    elements: new Proxy({}, {
      get(target, prop) {
        if (!(prop in target)) target[prop] = makeNode("input");
        return target[prop];
      },
    }),
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
      if (k === "class") this.className = String(v);
    },
    getAttribute(k) { return this.attrs.get(k) || null; },
    contains(other) { return other === this || this.children.some(child => child.contains(other)); },
    prepend(...items) { this.children.unshift(...items); },
    append(...items) {
      for (const item of items) {
        if (item && typeof item === "object") this.children.push(item);
      }
    },
    replaceChildren(...items) {
      this.children = [];
      this.append(...items);
    },
    addEventListener(type, fn) {
      const list = this.listeners.get(type) || [];
      list.push(fn);
      this.listeners.set(type, list);
    },
    dispatchEvent(ev) {
      const list = this.listeners.get(ev.type) || [];
      for (const fn of list) fn(ev);
    },
    click() {
      const list = this.listeners.get("click") || [];
      for (const fn of list) fn({ preventDefault() {} });
    },
    showModal() { this.open = true; },
    close() { this.open = false; },
    reset() {},
    getBoundingClientRect() { return { left: 0, top: 0, bottom: 20, right: 20, width: 20, height: 20 }; },
    querySelector(sel) {
      if (sel.startsWith("[data-account-status=")) {
        const want = sel.match(/="([^"]+)"/)?.[1];
        const walk = (n) => {
          if (!n || typeof n !== "object") return null;
          if (n.dataset && n.dataset.accountStatus === want) return n;
          for (const c of n.children || []) {
            const hit = walk(c);
            if (hit) return hit;
          }
          return null;
        };
        return walk(this);
      }
      return makeNode("div");
    },
    querySelectorAll(sel) {
      if (sel !== "[data-hl-key]") return [];
      const found = [];
      const walk = (current) => {
        for (const child of current.children || []) {
          if (child.getAttribute?.("data-hl-key") !== null) found.push(child);
          walk(child);
        }
      };
      walk(this);
      return found;
    },
  };
  return node;
}

async function runScenario(name, fetchHandler, options = {}) {
  const nodes = new Map();
  const getNode = (sel) => {
    if (!nodes.has(sel)) nodes.set(sel, makeNode("div"));
    return nodes.get(sel);
  };
  const timers = [];
  let beforeUnloadHandler = null;
  let nextTimerId = 1;
  const intervals = new Map();

  const storage = new Map([["ach-session", "test-token"]]);
  const ctx = {
    console,
    Date,
    Math,
    URL,
    Headers,
    AbortController,
    FormData: class { get() { return ""; } },
    Event: class { constructor(type) { this.type = type; } },
    sessionStorage: {
      getItem: (k) => storage.get(k) || null,
      setItem: (k, v) => storage.set(k, String(v)),
      removeItem: (k) => storage.delete(k),
    },
    document: {
      documentElement: makeNode("html"),
      querySelector: getNode,
      querySelectorAll: () => [],
      createElement: (tag) => makeNode(tag),
      createElementNS: (_ns, tag) => makeNode(tag),
    },
    window: null,
    fetch: (path, opts) => path === "/api/v1/preferences"
      ? (() => { if (opts?.method === "PUT") options.preferencePuts = (options.preferencePuts || 0) + 1; return { ok: true, status: 200, json: async () => ({ auto_refresh_seconds: options.autoRefreshSeconds || 0 }) }; })()
      : path === "/api/v1/evidence-preferences"
        ? (() => { if (opts?.method === "PUT") options.evidencePreferencePuts = (options.evidencePreferencePuts || 0) + 1; return { ok: true, status: 200, json: async () => ({ retain_redacted_screenshots: Boolean(options.retainRedactedScreenshots) }) }; })()
        : fetchHandler(path, opts, { timers, ctx }),
  };
  ctx.window = {
    innerWidth: 1280,
    innerHeight: 800,
    confirm: () => true,
    addEventListener(type, fn) { if (type === "beforeunload") beforeUnloadHandler = fn; },
    dispatchEvent() {},
    setTimeout(fn, delay) {
      const id = nextTimerId++;
      timers.push({ id, fn, delay, cancelled: false });
      return id;
    },
    clearTimeout(id) {
      const t = timers.find((x) => x.id === id);
      if (t) t.cancelled = true;
    },
    setInterval(fn, delay) {
      const id = nextTimerId++;
      intervals.set(id, { id, fn, delay });
      return id;
    },
    clearInterval(id) {
      intervals.delete(id);
    },
  };
  ctx.setTimeout = ctx.window.setTimeout;
  ctx.clearTimeout = ctx.window.clearTimeout;
  ctx.setInterval = ctx.window.setInterval;
  ctx.clearInterval = ctx.window.clearInterval;

  vm.runInNewContext(accountFormatSrc, ctx);
  vm.runInNewContext(accountEditorSrc, ctx);
  vm.runInNewContext(dialogsSrc, ctx);
  vm.runInNewContext(src, ctx);
  const flushMicrotasks = async () => {
    for (let i = 0; i < 40; i++) await Promise.resolve();
  };
  const runNextTimer = async (predicate) => {
    const idx = timers.findIndex((t) => !t.cancelled && (!predicate || predicate(t)));
    if (idx < 0) return null;
    const [timer] = timers.splice(idx, 1);
    timer.fn();
    await flushMicrotasks();
    return timer;
  };
  await flushMicrotasks();
  return { getNode, timers, intervals, storage, options, flushMicrotasks, runNextTimer, runBeforeUnload: () => beforeUnloadHandler?.() };
}

(async () => {
  // Scenario 1: Page reload sees status="running", automatically polls until terminal "succeeded",
  // and preserves PR #13 split right-side action card structure.
  let accountPollCount = 0;
  const s1 = await runScenario("reload-running", async (path) => {
    if (path === "/api/v1/health") return { ok: true, status: 200, json: async () => ({ status: "ok" }) };
    if (path === "/api/v1/settings") return { ok: true, status: 200, json: async () => ({ checkin_at: "09:00", jitter_minutes: 10, timezone: "Asia/Shanghai" }) };
    if (path === "/api/v1/system/info") return { ok: true, status: 200, json: async () => ({ version: "test", providers: ["sub2api"], browser: { status: "ok", engine: "go-rod-cdp", available: true }, browser_engine: { available: true, engine: "go-rod-cdp", status: "go-rod CDP · Chromium 已就绪" } }) };
    if (path === "/api/v1/proxies") return { ok: true, status: 200, json: async () => ({ proxies: [] }) };
    if (path.startsWith("/api/v1/usage/summary")) return { ok: true, status: 200, json: async () => ({ totals: {}, accounts: [], models: [], series: [] }) };
    if (path === "/api/v1/accounts") {
      accountPollCount++;
      const status = accountPollCount >= 3 ? "succeeded" : "running";
      return {
        ok: true,
        status: 200,
        json: async () => ({
          accounts: [{
            id: 7, name: "acc-7", site_type: "sub2api", base_url: "https://site.test",
            auth_mode: "password", checkin_mode: "browser_action", status,
            updated_at: new Date().toISOString(),
          }],
        }),
      };
    }
    if (path === "/api/v1/jobs") {
      const status = accountPollCount >= 3 ? "succeeded" : "running";
      return {
        ok: true,
        status: 200,
        json: async () => ({
          jobs: [{ id: "job-7", account_id: 7, status, message: "browser action check-in succeeded", evidence_level: "network" }],
        }),
      };
    }
    throw new Error("unexpected path: " + path);
  });

  // Initial load rendered running badge and preserved PR #13 split layout classes.
  const list1 = s1.getNode("#accounts-list");
  assert.strictEqual(list1.children.length, 1);
  assert.ok(list1.children[0].className.includes("account-card--split"), "PR #13 split card class lost");
  assert.ok(list1.children[0].children[1].className.includes("account-actions--grid"), "PR #13 right-side grid lost");
  assert.ok(s1.getNode("#accounts-message").textContent.includes("签到执行中"), "missing running message on reload");

  // Trigger poll #2 (still running) and poll #3 (reaches succeeded).
  const p2 = await s1.runNextTimer((t) => t.delay === 2500);
  assert.ok(p2, "expected poll timer scheduled when account is running after reload");
  const p3 = await s1.runNextTimer((t) => t.delay === 2500);
  assert.ok(p3, "expected continued poll timer while still running");

  assert.strictEqual(s1.intervals.size, 0, "elapsed interval must stop after all runs finish");
  assert.ok(s1.getNode("#accounts-message").textContent.includes("签到完成"), "expected completion message, got: " + s1.getNode("#accounts-message").textContent);
  const badgeAfter = list1.querySelector('[data-account-status="7"]');
  assert.strictEqual(badgeAfter.textContent, "签到成功");
  assert.strictEqual(badgeAfter.title, "succeeded");
  assert.ok(badgeAfter.className.includes("is-good"), "expected PR #14 is-good class, got: " + badgeAfter.className);

  // Scenario 2: #run-all triggers optimistic running state, survives a transient fetch timeout
  // via AbortController backoff, and recovers on subsequent poll.
  let runAllPhase = 0;
  let abortedObserved = false;
  const s2 = await runScenario("run-all-and-timeout-backoff", (path, opts, env) => {
    if (path === "/api/v1/health") return Promise.resolve({ ok: true, status: 200, json: async () => ({ status: "ok" }) });
    if (path === "/api/v1/settings") return Promise.resolve({ ok: true, status: 200, json: async () => ({ checkin_at: "09:00", jitter_minutes: 10, timezone: "Asia/Shanghai" }) });
    if (path === "/api/v1/system/info") return Promise.resolve({ ok: true, status: 200, json: async () => ({ version: "test", providers: ["newapi"], browser: { status: "ok", engine: "go-rod-cdp", available: true }, browser_engine: { available: true, engine: "go-rod-cdp" } }) });
    if (path === "/api/v1/proxies") return Promise.resolve({ ok: true, status: 200, json: async () => ({ proxies: [] }) });
    if (path.startsWith("/api/v1/usage/summary")) return Promise.resolve({ ok: true, status: 200, json: async () => ({ totals: {}, accounts: [], models: [], series: [] }) });
    if (path === "/api/v1/checkin/run-all") {
      runAllPhase = 1;
      return Promise.resolve({ ok: true, status: 202, json: async () => ({ jobs: [{ id: "job-1", account_id: 1, status: "queued" }] }) });
    }
    if (path === "/api/v1/accounts") {
      if (runAllPhase === 1) {
        // Simulate hung network request aborted by api()'s 15s AbortController timeout.
        runAllPhase = 2;
        return new Promise((_resolve, reject) => {
          opts.signal.addEventListener("abort", () => {
            abortedObserved = true;
            reject(new Error("Aborted"));
          });
        });
      }
      const status = runAllPhase >= 2 ? "succeeded" : "pending";
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({
          accounts: [{ id: 1, name: "acc-1", site_type: "newapi", base_url: "https://site.test", auth_mode: "token", checkin_mode: "api", status }],
        }),
      });
    }
    if (path === "/api/v1/jobs") {
      if (runAllPhase === 0) {
        return Promise.resolve({ ok: true, status: 200, json: async () => ({ jobs: [] }) });
      }
      const status = runAllPhase >= 2 ? "succeeded" : "queued";
      return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({ jobs: [{ id: "job-1", account_id: 1, status, message: "ok" }] }),
      });
    }
    return Promise.reject(new Error("unexpected path: " + path));
  });

  // Click #run-all.
  s2.getNode("#run-all").click();
  await s2.flushMicrotasks();
  assert.ok(s2.getNode("#accounts-message").textContent.includes("签到执行中"), "run-all should immediately show running feedback");

  // Run the 1500ms poll -> triggers hung /api/v1/accounts fetch.
  const pollKick = await s2.runNextTimer((t) => t.delay === 1500);
  assert.ok(pollKick, "expected 1500ms poll after run-all");

  // Fire the 15000ms AbortController timeout timer -> must abort fetch and schedule backoff retry (5000ms).
  const timeoutFire = await s2.runNextTimer((t) => t.delay === 15000);
  assert.ok(timeoutFire && abortedObserved, "expected api() AbortController timeout to abort hung request");
  assert.ok(s2.getNode("#accounts-message").textContent.includes("请求超时"), "expected timeout retry notice, got: " + s2.getNode("#accounts-message").textContent);

  // Fire backoff retry timer (5000ms) -> recovers cleanly to succeeded.
  const backoffRetry = await s2.runNextTimer((t) => t.delay === 5000);
  assert.ok(backoffRetry, "expected backoff retry timer after transient poll timeout");
  assert.ok(s2.getNode("#accounts-message").textContent.includes("签到完成"), "expected recovery completion after retry, got: " + s2.getNode("#accounts-message").textContent);
  assert.strictEqual(s2.intervals.size, 0, "elapsed timer must stop after recovery");

  // A response can still hang after its headers arrive. Never mistake an aborted body for an empty list.
  const ok = (data) => ({ ok: true, status: 200, json: async () => data });
  let phase = 0;
  const s3 = await runScenario("staggered-batch", async (path, opts) => {
    if (path === "/api/v1/checkin/run-all") {
      phase = 1;
      return ok({ jobs: [1, 2].map((id) => ({ id: "batch-" + id, account_id: id, status: "queued" })) });
    }
    if (path === "/api/v1/accounts") {
      if (phase === 1) {
        return { ok: true, status: 200, json: () => new Promise((_resolve, reject) => {
          opts.signal.addEventListener("abort", () => reject(new Error("Body aborted")));
        }) };
      }
      return ok({ accounts: [1, 2].map((id) => ({
        id, name: "acc-" + id, site_type: "newapi", base_url: "https://site.test",
        status: phase === 0 ? "pending" : id === 1 ? "failed" : phase === 2 ? "running" : "already_checked_in",
      })) });
    }
    if (path === "/api/v1/jobs") {
      return ok({ jobs: !phase ? [] : [1, 2].map((id) => ({
        id: "batch-" + id, account_id: id,
        status: phase === 1 ? "queued" : id === 1 ? "failed" : phase === 2 ? "running" : "already_checked_in",
      })) });
    }
    return ok({});
  });
  const message = s3.getNode("#accounts-message");
  s3.getNode("#run-all").click();
  await s3.flushMicrotasks();
  assert.ok(await s3.runNextTimer((t) => t.delay === 1500));
  assert.ok(await s3.runNextTimer((t) => t.delay === 15000));
  assert.match(message.textContent, /请求超时/, "aborted response body must trigger retry");
  assert.strictEqual(s3.getNode("#accounts-list").children.length, 2, "retain cards through timeout");
  for (const ticker of s3.intervals.values()) ticker.fn();
  assert.match(message.textContent, /请求超时/, "ticker must not overwrite the retry notice");
  phase = 2;
  assert.ok(await s3.runNextTimer((t) => t.delay === 5000));
  assert.strictEqual(s3.intervals.size, 1, "continue tracking the second account");
  phase = 3;
  assert.ok(await s3.runNextTimer((t) => t.delay === 2500));
  assert.strictEqual(s3.intervals.size, 0, "already_checked_in is terminal");
  assert.match(message.textContent, /今日已签 1 个/, "report already checked in separately");
  assert.match(message.textContent, /异常 1 个/, "retain failed jobs from previous polls");
  assert.ok(!s3.timers.some((t) => !t.cancelled), "idle after all jobs reach terminal status");
  const s3Badge1 = s3.getNode("#accounts-list").querySelector('[data-account-status="1"]');
  const s3Badge2 = s3.getNode("#accounts-list").querySelector('[data-account-status="2"]');
  assert.strictEqual(s3Badge1.textContent, "签到失败");
  assert.strictEqual(s3Badge1.title, "failed");
  assert.ok(s3Badge1.className.includes("is-error"), "expected is-error class on failed badge");
  assert.strictEqual(s3Badge2.textContent, "今日已签");
  assert.strictEqual(s3Badge2.title, "already_checked_in");
  assert.ok(s3Badge2.className.includes("is-already"), "expected is-already class on already_checked_in badge");


  // Scenario 4: logout invalidates an in-flight poll; its stale running response
  // must neither recreate the elapsed ticker nor schedule another request.
  let initialAccountRead = 0;
  let resolveStaleAccounts;
  let resolveStaleJobs;
  const s4 = await runScenario("stale-poll-after-logout", (path) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return ok({ checkin_at: "09:00", jitter_minutes: 0, timezone: "UTC" });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    if (path === "/api/v1/proxies") return ok({ proxies: [] });
    if (path.startsWith("/api/v1/usage/summary")) return ok({ totals: {}, accounts: [], models: [], series: [] });
    if (path === "/api/v1/checkin/run-all") return ok({ jobs: [{ id: "j10", account_id: 10, status: "queued" }] });
    if (path === "/api/v1/accounts") {
      initialAccountRead++;
      if (initialAccountRead === 1) return ok({ accounts: [{ id: 9, name: "stale", site_type: "newapi", base_url: "https://site.test", status: "running" }] });
      if (initialAccountRead === 2) return new Promise((resolve) => { resolveStaleAccounts = resolve; });
      return ok({ accounts: [{ id: 10, name: "new", site_type: "newapi", base_url: "https://site.test", status: "running" }] });
    }
    if (path === "/api/v1/jobs") {
      if (initialAccountRead === 1) return ok({ jobs: [{ id: "j9", account_id: 9, status: "running" }] });
      if (initialAccountRead === 2) return new Promise((resolve) => { resolveStaleJobs = resolve; });
      return ok({ jobs: [{ id: "j10", account_id: 10, status: "running" }] });
    }
    return ok({});
  });
  assert.ok(await s4.runNextTimer((t) => t.delay === 2500), "expected poll request");
  s4.getNode("#logout").click();
  assert.strictEqual(s4.intervals.size, 0, "ticker must be cleared on logout");
  assert.ok(!s4.timers.some((t) => !t.cancelled && (t.delay === 1500 || t.delay === 2500)), "scheduled poll must be cleared on logout");
  s4.storage.set("ach-session", "new-token");
  s4.getNode("#run-all").click();
  await s4.flushMicrotasks();
  // Relogin and run-all must not deadlock behind a stale request.
  assert.ok(s4.getNode("#accounts-message").textContent.includes("\u7b7e\u5230\u6267\u884c\u4e2d"), "new run-all should remain active");
  assert.ok(await s4.runNextTimer((t) => t.delay === 1500), "new poll blocked by old in-flight request");
  const runningMessage = s4.getNode("#accounts-message").textContent;
  const runningIntervals = s4.intervals.size;
  resolveStaleAccounts(ok({ accounts: [{ id: 9, name: "stale", site_type: "newapi", base_url: "https://site.test", status: "running" }] }));
  resolveStaleJobs(ok({ jobs: [{ id: "j9", account_id: 9, status: "running" }] }));
  await s4.flushMicrotasks();
  assert.strictEqual(s4.intervals.size, runningIntervals, "old request changed ticker for new run");
  assert.strictEqual(s4.getNode("#accounts-message").textContent, runningMessage, "old response overwrote new run state");
  assert.ok(s4.timers.some((t) => !t.cancelled && t.delay === 2500), "new run polling stopped after stale response");
  // A poll error made stale by a new optimistic run must neither overwrite it nor strand polling.
  let pollAccountReads = 0, rejectOldPoll;
  const s5 = await runScenario("stale-poll-error-after-run-all", (path) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return ok({ checkin_at: "09:00", jitter_minutes: 0, timezone: "UTC" });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    if (path === "/api/v1/proxies") return ok({ proxies: [] });
    if (path.startsWith("/api/v1/usage/summary")) return ok({ totals: {}, accounts: [], models: [], series: [] });
    if (path === "/api/v1/checkin/run-all") return ok({ jobs: [{ id: "j10", account_id: 10, status: "queued" }] });
    if (path === "/api/v1/accounts") {
      pollAccountReads++;
      if (pollAccountReads === 1) return ok({ accounts: [{ id: 9, name: "stale", site_type: "newapi", base_url: "https://site.test", status: "running" }] });
      if (pollAccountReads === 2) return new Promise((_, reject) => { rejectOldPoll = reject; });
      return ok({ accounts: [{ id: 10, name: "new", site_type: "newapi", base_url: "https://site.test", status: "running" }] });
    }
    if (path === "/api/v1/jobs") return ok({ jobs: [{ id: pollAccountReads >= 3 ? "j10" : "j9", account_id: pollAccountReads >= 3 ? 10 : 9, status: "running" }] });
    return ok({});
  });
  assert.ok(await s5.runNextTimer((t) => t.delay === 2500), "expected old poll before run-all");
  s5.getNode("#run-all").click();
  await s5.flushMicrotasks();
  const optimisticMessage = s5.getNode("#accounts-message").textContent;
  assert.strictEqual(s5.intervals.size, 1, "run-all should start tracking its optimistic job");
  assert.ok(await s5.runNextTimer((t) => t.delay === 1500), "optimistic poll timer did not fire");
  rejectOldPoll(new Error("stale poll failed"));
  await s5.flushMicrotasks();
  assert.strictEqual(s5.getNode("#accounts-message").textContent, optimisticMessage, "stale catch overwrote new run");
  assert.ok(s5.timers.some((t) => !t.cancelled && (t.delay === 1500 || t.delay === 2500)), "new run stranded after stale poll catch");
  assert.ok(await s5.runNextTimer((t) => t.delay === 1500 || t.delay === 2500), "new run polling timer did not fire");
  assert.ok(pollAccountReads >= 3, "new run did not issue a follow-up poll");
  // A stale initial account-load rejection must not overwrite a newer run-all.
  let rejectInitialAccounts;
  let bootAccountsReads = 0;
  const s6 = await runScenario("stale-load-catch-after-run-all", (path) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return ok({ checkin_at: "09:00", jitter_minutes: 0, timezone: "UTC" });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    if (path === "/api/v1/proxies") return ok({ proxies: [] });
    if (path.startsWith("/api/v1/usage/summary")) return ok({ totals: {}, accounts: [], models: [], series: [] });
    if (path === "/api/v1/checkin/run-all") return ok({ jobs: [{ id: "j11", account_id: 11, status: "queued" }] });
    if (path === "/api/v1/accounts") {
      bootAccountsReads++;
      if (bootAccountsReads === 1) return new Promise((_, reject) => { rejectInitialAccounts = reject; });
      return ok({ accounts: [{ id: 11, name: "new", site_type: "newapi", base_url: "https://site.test", status: "running" }] });
    }
    if (path === "/api/v1/jobs") return ok({ jobs: [{ id: "j11", account_id: 11, status: "running" }] });
    return ok({});
  });
  s6.getNode("#run-all").click();
  await s6.flushMicrotasks();
  const newRunMessage = s6.getNode("#accounts-message").textContent;
  rejectInitialAccounts(new Error("stale load failed"));
  await s6.flushMicrotasks();
  assert.strictEqual(s6.getNode("#accounts-message").textContent, newRunMessage, "stale initial load catch overwrote run-all");
  // A delayed 401 from the previous login must not clear a newly issued session.
  let resolveOld401;
  const s7 = await runScenario("stale-401-after-relogin", (path) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return ok({ checkin_at: "09:00", jitter_minutes: 0, timezone: "UTC" });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    if (path === "/api/v1/proxies") return ok({ proxies: [] });
    if (path.startsWith("/api/v1/usage/summary")) return ok({ totals: {}, accounts: [], models: [], series: [] });
    if (path === "/api/v1/checkin/run-all") return new Promise((resolve) => { resolveOld401 = resolve; });
    if (path === "/api/v1/accounts") return ok({ accounts: [] });
    if (path === "/api/v1/jobs") return ok({ jobs: [] });
    return ok({});
  });
  s7.getNode("#run-all").click();
  await s7.flushMicrotasks();
  s7.getNode("#logout").click();
  s7.storage.set("ach-session", "fresh-token");
  resolveOld401({ ok: false, status: 401, json: async () => ({ error: "expired" }) });
  await s7.flushMicrotasks();
  assert.strictEqual(s7.storage.get("ach-session"), "fresh-token", "stale 401 cleared fresh session token");

  // Scenario 8: Delayed 401 responses from runCheckin and refreshAccount
  // must never clear a newly issued session token or overwrite new session messages.
  let resolveOldCheckin401;
  let resolveOldRefresh401;
  let accountRefreshMethod = "";
  const s8 = await runScenario("stale-401-dashboard-checkin-refresh", (path, opts) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return ok({ checkin_at: "09:00", jitter_minutes: 0, timezone: "UTC" });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    if (path === "/api/v1/proxies") return ok({ proxies: [] });
    if (path.startsWith("/api/v1/usage/summary")) return ok({ totals: {}, accounts: [], models: [], series: [] });
    if (path === "/api/v1/accounts") {
      return ok({ accounts: [{ id: 5, name: "chatflows", site_type: "sub2api", base_url: "https://site.test", auth_mode: "password", checkin_mode: "browser_action", status: "succeeded" }] });
    }
    if (path === "/api/v1/jobs") return ok({ jobs: [] });
    if (path === "/api/v1/accounts/5/checkin") return new Promise((resolve) => { resolveOldCheckin401 = resolve; });
    if (path === "/api/v1/accounts/5/refresh") { accountRefreshMethod = opts.method; return new Promise((resolve) => { resolveOldRefresh401 = resolve; }); }
    return ok({});
  });
  const collectButtons = (root) => {
    const out = [];
    const walk = (n) => {
      if (!n || typeof n !== "object") return;
      if (n.tagName === "BUTTON") out.push(n);
      for (const c of n.children || []) walk(c);
    };
    walk(root);
    return out;
  };
  const cardButtons = collectButtons(s8.getNode("#accounts-list"));
  const checkinBtn = cardButtons.find((b) => b.textContent === "立即签到");
  const refreshBtn = cardButtons.find((b) => b.textContent === "刷新数据");
  assert.ok(checkinBtn && refreshBtn, "expected checkin and refresh buttons on rendered card");
  checkinBtn.click();
  refreshBtn.click();
  await s8.flushMicrotasks();
  assert.strictEqual(accountRefreshMethod, "POST", "manual account refresh button must force upstream refresh");
  // Simulate token rotation / re-login.
  s8.getNode("#logout").click();
  s8.storage.set("ach-session", "relogin-token-2");
  s8.getNode("#accounts-message").textContent = "fresh-session-ready";
  resolveOldCheckin401({ ok: false, status: 401, json: async () => ({ error: "old checkin expired" }) });
  resolveOldRefresh401({ ok: false, status: 401, json: async () => ({ error: "old refresh expired" }) });
  await s8.flushMicrotasks();
  assert.strictEqual(s8.storage.get("ach-session"), "relogin-token-2", "stale checkin/refresh 401 cleared fresh session token");
  assert.strictEqual(s8.getNode("#accounts-message").textContent, "fresh-session-ready", "stale checkin/refresh 401 overwrote fresh message");
  // Scenario 9: Even if token changes directly without epoch bump, requestToken guard must protect the new token.
  let resolveDirect401;
  const s9 = await runScenario("stale-401-token-mismatch-without-logout", (path) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return new Promise((resolve) => { resolveDirect401 = resolve; });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    return ok({});
  });
  s9.storage.set("ach-session", "rotated-token-3");
  resolveDirect401({ ok: false, status: 401, json: async () => ({ error: "old dashboard expired" }) });
  await s9.flushMicrotasks();
  assert.strictEqual(s9.storage.get("ach-session"), "rotated-token-3", "stale loadDashboard 401 cleared rotated session token");
  // Scenario 10: Delayed non-401 usage summary failure after logout/relogin must not overwrite fresh #stats-meta.
  let rejectOldStats;
  const s10 = await runScenario("stale-usage-summary-non401-error", (path) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return ok({ checkin_at: "09:00", jitter_minutes: 0, timezone: "UTC" });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    if (path === "/api/v1/proxies") return ok({ proxies: [] });
    if (path === "/api/v1/accounts") return ok({ accounts: [] });
    if (path === "/api/v1/jobs") return ok({ jobs: [] });
    if (path.startsWith("/api/v1/usage/summary")) return new Promise((_, reject) => { rejectOldStats = reject; });
    return ok({});
  });
  s10.getNode("#logout").click();
  s10.storage.set("ach-session", "fresh-stats-token");
  s10.getNode("#stats-meta").textContent = "fresh-stats-meta";
  rejectOldStats(new Error("old stats 500"));
  await s10.flushMicrotasks();
  assert.strictEqual(s10.getNode("#stats-meta").textContent, "fresh-stats-meta", "stale non-401 usage summary error overwrote fresh stats meta");

  // Scenario 11: the browser timer reads backend caches; only the manual button forces upstream refresh.
  let summaryGets = 0, summaryRefreshes = 0, summaryRefreshMethod = "", accountGets = 0;
  const s11 = await runScenario("backend-cache-auto-refresh", (path, opts) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return ok({ checkin_at: "09:00", jitter_minutes: 0, timezone: "UTC" });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    if (path === "/api/v1/proxies") return ok({ proxies: [] });
    if (path === "/api/v1/usage/summary/refresh?window=7d") { summaryRefreshes++; summaryRefreshMethod = opts.method; return ok({ totals: {}, accounts: [], models: [], series: [] }); }
    if (path.startsWith("/api/v1/usage/summary?")) { summaryGets++; return ok({ totals: {}, accounts: [], models: [], series: [] }); }
    if (path === "/api/v1/accounts") { accountGets++; return ok({ accounts: [] }); }
    if (path === "/api/v1/jobs") return ok({ jobs: [] });
    return ok({});
  }, { autoRefreshSeconds: 7200 });
  const dashboardTimer = [...s11.intervals.values()].find((timer) => timer.delay === 7200000);
  assert.ok(dashboardTimer, "saved interval should start the dashboard cache timer");
  const intervalControl11 = s11.getNode("#dashboard-refresh-interval");
  intervalControl11.value = "7200";
  intervalControl11.dispatchEvent({ type: "change" });
  await s11.flushMicrotasks();
  assert.strictEqual(s11.options.preferencePuts, 1, "changing the interval must save the 7200-second preference");
  assert.ok([...s11.intervals.values()].some((timer) => timer.delay === 7200000), "saved 7200-second interval should restart the dashboard cache timer");
  intervalControl11.value = "0";
  intervalControl11.dispatchEvent({ type: "change" });
  await s11.flushMicrotasks();
  assert.strictEqual(s11.options.preferencePuts, 2, "turning off the interval must save the disabled preference");
  assert.strictEqual(s11.intervals.size, 0, "disabled interval must clear the dashboard cache timer");
  intervalControl11.value = "7200";
  intervalControl11.dispatchEvent({ type: "change" });
  await s11.flushMicrotasks();
  assert.strictEqual(s11.options.preferencePuts, 3, "re-enabling the interval must save the 7200-second preference");
  assert.ok([...s11.intervals.values()].some((timer) => timer.delay === 7200000), "re-enabled 7200-second interval should start the dashboard cache timer");
  const initialSummaryGets = summaryGets, initialAccountGets = accountGets;
  dashboardTimer.fn();
  await s11.flushMicrotasks();
  assert.ok(summaryGets > initialSummaryGets, "automatic timer must GET cached usage summary");
  assert.ok(accountGets > initialAccountGets, "automatic timer must GET updated account caches");
  assert.strictEqual(summaryRefreshes, 0, "automatic timer must not force summary refresh");
  s11.getNode("#stats-refresh").click();
  await s11.flushMicrotasks();
  assert.strictEqual(summaryRefreshes, 1, "manual refresh button must force upstream summary refresh");
  assert.strictEqual(summaryRefreshMethod, "POST", "manual summary refresh button must POST");
  s11.getNode("#logout").click();
  assert.strictEqual(s11.intervals.size, 0, "logout must clear backend cache timer");

  // Scenario 12: trend legend and bars use the same categories, colors, and hover keys.
  const trendSummary = {
    totals: { total_tokens: 735, prompt_tokens: 600, completion_tokens: 135, calls: 8, cache_tokens: 0, cost_usd: 0 },
    accounts: [],
    models: [{ model: "legend-only", total_tokens: 1000, calls: 1, prompt_tokens: 1000, cost_usd: 0 }],
    series: [
      { start: Math.floor(Date.now() / 1000) - 3600, tokens: [
        { model: "m1", tokens: 70 }, { model: "m2", tokens: 60 }, { model: "m3", tokens: 50 },
        { model: "m4", tokens: 45 }, { model: "m5", tokens: 40 }, { model: "m6", tokens: 35 },
        { model: "m7", tokens: 30 }, { model: "Sub2API 汇总", tokens: 2, aggregate: true },
      ] },
      { start: Math.floor(Date.now() / 1000), tokens: [
        { model: "m1", tokens: 50 }, { model: "m2", tokens: 50 }, { model: "m3", tokens: 50 },
        { model: "m4", tokens: 45 }, { model: "m5", tokens: 40 }, { model: "m6", tokens: 35 },
        { model: "m7", tokens: 30 }, { model: "Sub2API 汇总", tokens: 3, aggregate: true },
      ] },
    ],
    synced_at: new Date().toISOString(), from_cache: true, failed_count: 0, account_count: 0, succeeded_count: 0,
  };
  const s12 = await runScenario("trend-legend-bars-consistency", (path) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return ok({ checkin_at: "09:00", jitter_minutes: 0, timezone: "UTC" });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    if (path === "/api/v1/proxies") return ok({ proxies: [] });
    if (path.startsWith("/api/v1/usage/summary?")) return ok(trendSummary);
    if (path === "/api/v1/accounts") return ok({ accounts: [] });
    if (path === "/api/v1/jobs") return ok({ jobs: [] });
    return ok({});
  });
  const legend12 = s12.getNode("#stats-legend");
  const chart12 = s12.getNode("#stats-bars").children[0];
  const legendItems12 = legend12.children;
  const barSegments12 = chart12.children.filter((node) => node.getAttribute("class") === "bar-seg");
  const legendKeys12 = new Set(legendItems12.map((item) => item.getAttribute("data-hl-key")));
  const barKeys12 = new Set(barSegments12.map((segment) => segment.getAttribute("data-hl-key")));
  assert.deepStrictEqual([...legendKeys12].sort(), [...barKeys12].sort(), "legend categories must exactly match rendered trend categories");
  assert.ok(!legendItems12.some((item) => item.children[1].textContent === "legend-only"), "models absent from trend bars must not appear in legend");
  assert.ok(legendItems12.some((item) => item.children[1].textContent === "Sub2API 汇总"), "aggregate trend series must have a legend entry");
  assert.ok(legendItems12.some((item) => item.children[1].textContent === "其他 2 项"), "hidden categories must share one explicit other entry");
  assert.strictEqual(barSegments12.filter((segment) => segment.getAttribute("data-hl-key") === "m6" || segment.getAttribute("data-hl-key") === "m7").length, 0, "hidden models must be grouped into one other bar segment");
  const colorsByKey12 = new Map(legendItems12.map((item) => [item.getAttribute("data-hl-key"), item.children[0].style.background]));
  for (const segment of barSegments12) {
    assert.strictEqual(segment.getAttribute("fill"), colorsByKey12.get(segment.getAttribute("data-hl-key")), "legend swatch and bar fill must match");
  }
  const aggregateKey12 = "aggregate:Sub2API 汇总";
  const aggregateLegend12 = legendItems12.find((item) => item.getAttribute("data-hl-key") === aggregateKey12);
  const aggregateSegments12 = barSegments12.filter((segment) => segment.getAttribute("data-hl-key") === aggregateKey12);
  assert.ok(aggregateLegend12 && aggregateSegments12.length, "aggregate category must share its highlight key between legend and bars");
  aggregateLegend12.dispatchEvent({ type: "mouseenter" });
  assert.ok(aggregateSegments12.every((segment) => segment.className.includes("is-hl")), "aggregate hover must highlight its bar segments");
  aggregateLegend12.dispatchEvent({ type: "mouseleave" });
  const otherLegend12 = legendItems12.find((item) => item.getAttribute("data-hl-key") === "trend:other");
  const otherSegments12 = barSegments12.filter((segment) => segment.getAttribute("data-hl-key") === "trend:other");
  otherLegend12.dispatchEvent({ type: "mouseenter" });
  assert.ok(otherSegments12.every((segment) => segment.className.includes("is-hl")), "other hover must highlight the grouped bar segments");
  otherLegend12.dispatchEvent({ type: "mouseleave" });
  const firstZone12 = chart12.children.find((node) => node.getAttribute("class") === "bar-zone");
  firstZone12.dispatchEvent({ type: "mousemove", clientX: 100, clientY: 100 });
  const tooltip12 = s12.getNode("#stats-tooltip");
  const tooltipRows12 = tooltip12.children.filter((node) => node.className === "tip-row");
  assert.ok(tooltipRows12.some((row) => row.children[1].textContent.includes("其他 2 项 · 65")), "tooltip must report summed hidden-model tokens");

  const s13 = await runScenario("cache-timer-unload-cleanup", (path) => {
    if (path === "/api/v1/health") return ok({ status: "ok" });
    if (path === "/api/v1/settings") return ok({ checkin_at: "09:00", jitter_minutes: 0, timezone: "UTC" });
    if (path === "/api/v1/system/info") return ok({ version: "test", providers: [], browser: {} });
    if (path === "/api/v1/proxies") return ok({ proxies: [] });
    if (path.startsWith("/api/v1/usage/summary")) return ok({ totals: {}, accounts: [], models: [], series: [] });
    if (path === "/api/v1/accounts") return ok({ accounts: [] });
    if (path === "/api/v1/jobs") return ok({ jobs: [] });
    return ok({});
  }, { autoRefreshSeconds: 900 });
  assert.ok([...s13.intervals.values()].some((timer) => timer.delay === 900000), "dashboard cache timer should be active before unload");
  s13.runBeforeUnload();
  assert.strictEqual(s13.intervals.size, 0, "page unload must clear dashboard cache timer");
  console.log("FRONTEND_POLLING_TESTS_OK");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
`

	cmd := exec.Command(nodeBin, "-e", script)
	cmd.Env = append(cmd.Environ(), "APP_JS_PATH="+appJSPath, "ACCOUNT_FORMAT_JS_PATH="+accountFormatJSPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("frontend app.js polling test failed: %v\noutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "FRONTEND_POLLING_TESTS_OK") {
		t.Fatalf("unexpected node output: %s", string(out))
	}
}

func TestFrontendJSUnitTests(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	cmd := exec.Command(nodeBin, "--test", "account-format.test.js", "account-editor.test.js", "admin-proxy.test.js", "dialogs.test.js")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node --test failed: %v\noutput:\n%s", err, string(out))
	}
}
