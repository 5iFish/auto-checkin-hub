"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const staticDir = path.join(__dirname, "static");
const indexHTML = fs.readFileSync(path.join(staticDir, "index.html"), "utf8");
const adminJS = fs.readFileSync(path.join(staticDir, "admin.js"), "utf8");
const appJS = fs.readFileSync(path.join(staticDir, "app.js"), "utf8");

function makeNode(tag) {
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    className: "",
    textContent: "",
    hidden: false,
    disabled: false,
    open: false,
    required: false,
    autofocus: false,
    checked: false,
    value: "",
    type: "",
    name: "",
    id: "",
    step: "",
    min: "",
    autocomplete: "",
    dataset: {},
    style: {},
    parentElement: null,
    children: [],
    listeners: new Map(),
    attrs: new Map(),
    classList: {
      add(cls) {
        if (!node.className.split(/\s+/).includes(cls)) {
          node.className = `${node.className} ${cls}`.trim();
        }
      },
      remove(cls) {
        node.className = node.className.split(/\s+/).filter((c) => c && c !== cls).join(" ");
      },
      toggle(cls, force) {
        if (force) this.add(cls);
        else this.remove(cls);
      },
    },
    setAttribute(k, v) { this.attrs.set(k, String(v)); },
    getAttribute(k) { return this.attrs.get(k) || null; },
    removeAttribute(k) { this.attrs.delete(k); },
    contains(other) { return other === this || this.children.some((c) => c.contains(other)); },
    prepend(...items) {
      for (const item of items.reverse()) {
        if (item && typeof item === "object") {
          item.parentElement = this;
          this.children.unshift(item);
        }
      }
    },
    append(...items) {
      for (const item of items) {
        if (item && typeof item === "object") {
          item.parentElement = this;
          this.children.push(item);
        }
      }
    },
    replaceChildren(...items) {
      this.children = [];
      this.append(...items);
    },
    closest(sel) {
      if (sel.startsWith(".")) {
        const cls = sel.slice(1);
        for (let cur = this; cur; cur = cur.parentElement) {
          if (cur.className.split(/\s+/).includes(cls)) return cur;
        }
      }
      return null;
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
      this.dispatchEvent({ type: "click", preventDefault() {} });
    },
    close() { this.open = false; },
    reset() {},
    querySelectorAll(sel) {
      const out = [];
      const walk = (n) => {
        for (const c of n.children || []) {
          if (sel === "button" && c.tagName === "BUTTON") out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    },
  };
  return node;
}

function collectInputs(root) {
  const map = new Map();
  const walk = (n) => {
    if ((n.tagName === "INPUT" || n.tagName === "SELECT" || n.tagName === "TEXTAREA") && n.name) {
      map.set(n.name, n);
    }
    for (const c of n.children || []) walk(c);
  };
  walk(root);
  return map;
}

function collectText(root) {
  let out = root.textContent || "";
  for (const c of root.children || []) out += " " + collectText(c);
  return out;
}

function createAdminEnv(fetchHandler) {
  const nodes = new Map();
  const getNode = (sel) => {
    if (!nodes.has(sel)) nodes.set(sel, makeNode("div"));
    return nodes.get(sel);
  };
  const resourceFields = getNode("#resource-fields");
  const resourceForm = getNode("#resource-form");
  resourceForm.elements = new Proxy({}, {
    get(_target, prop) {
      const inputs = collectInputs(resourceFields);
      if (prop === "namedItem") return (name) => inputs.get(name) || null;
      return inputs.get(String(prop)) || null;
    },
  });

  const addProxyBtn = makeNode("button");
  addProxyBtn.dataset.add = "proxies";
  const proxiesTabBtn = makeNode("button");
  proxiesTabBtn.dataset.tab = "system-panel";
  const proxiesPanel = getNode("#system-panel");
  proxiesPanel.id = "system-panel";

  const dispatchedEvents = [];
  const ctx = {
    console,
    Date,
    Number,
    Boolean,
    Headers,
    Event: class { constructor(type) { this.type = type; } },
    sessionStorage: { getItem: () => "session-token" },
    consoleDialogs: {
      rememberListFocus: () => () => {},
      open: (dlg) => { dlg.open = true; },
      busy: () => () => true,
      saveError: () => {},
      confirmDelete: async () => true,
    },
    document: {
      querySelector: (sel) => {
        if (sel === '[data-add="proxies"]') return addProxyBtn;
        return getNode(sel);
      },
      querySelectorAll: (sel) => {
        if (sel === "[data-add]") return [addProxyBtn];
        if (sel === "[data-tab]") return [proxiesTabBtn];
        if (sel === ".tab-panel") return [proxiesPanel];
        return [];
      },
      createElement: (tag) => makeNode(tag),
    },
    window: {
      addEventListener() {},
      dispatchEvent(ev) { dispatchedEvents.push(ev.type); },
    },
    fetch: fetchHandler,
  };
  vm.runInNewContext(adminJS, ctx);
  const flush = async () => {
    for (let i = 0; i < 30; i += 1) await Promise.resolve();
  };
  return { getNode, addProxyBtn, proxiesTabBtn, resourceFields, resourceForm, dispatchedEvents, flush };
}

test("proxy UI copy removes global proxy wording and explains explicit per-account binding", () => {
  assert.doesNotMatch(adminJS, /0\s*为全局/, "admin.js must not label account_id=0 as global");
  assert.doesNotMatch(indexHTML, /0\s*为全局/, "index.html must not label account_id=0 as global");
  assert.match(indexHTML, /代理不会全局生效/);
  assert.match(indexHTML, /未绑定代理的账号一律直连/);
  assert.match(indexHTML, /留空直连，不会全局生效/);
});

test("top navigation consolidates system configuration into three tabs", () => {
  const tabs = [...indexHTML.matchAll(/class="tab(?: active)?" data-tab="([^"]+)"[^>]*>([^<]+)</g)];
  assert.deepEqual(tabs.map(([, id, label]) => [id, label]), [
    ["accounts-panel", "账号与签到"],
    ["system-panel", "系统设置"],
    ["traces-panel", "过检审计"],
  ]);
  assert.match(indexHTML, /id="system-panel"[^>]*aria-label="系统设置"/);
  assert.match(indexHTML, /id="system-status-title">系统状态/);
  assert.match(indexHTML, /id="settings-form"/);
  assert.match(indexHTML, /id="llm-list"/);
  assert.match(indexHTML, /id="proxies-list"/);
  assert.match(indexHTML, /id="notify-list"/);
  assert.doesNotMatch(indexHTML, /data-tab="llm-panel"|data-tab="proxies-panel"/);
  assert.doesNotMatch(adminJS, /automation-panel|notify-panel/);
});

test("SPA settings restore, save and clear fields according to the selected mode", () => {
  const browser = ["browser_token_storage_key", "browser_session_token_storage_key", "browser_user_storage_key", "browser_user_json_storage_key", "challenge_success_selector"];
  const page = ["checkin_response_url", "checkin_response_success_key", "checkin_success_selector", "checkin_already_selector"];
  const keys = [...browser, ...page];
  const elements = Object.fromEntries(keys.map(key => [key, makeNode("input")]));
  elements.auth_mode = { value: "token" };
  elements.site_type = { value: "newapi" };
  elements.checkin_mode = { value: "browser_action" };
  const account = Object.fromEntries(keys.map(key => [key, `value-${key}`]));
  const ctx = {
    accountForm: { elements }, editingAccount: account,
    FormData: class { get(key) { return elements[key]?.value; } },
  };
  const helpers = appJS.slice(appJS.indexOf("const browserFields ="), appJS.indexOf("function updateCheckInModeFields"));
  vm.runInNewContext(helpers, ctx);
  for (const key of keys) elements[key].value = ctx.advancedValue(account, key);
  assert.deepEqual({ ...ctx.credentialsFromForm() }, account);
  for (const key of keys) elements[key].value = "";
  assert.deepEqual([...ctx.clearedPageCheckInFields()], keys);
  elements.checkin_mode.value = "api";
  assert.deepEqual([...ctx.clearedPageCheckInFields()], browser);
  for (const key of keys) elements[key].value = account[key];
  assert.deepEqual(Object.keys(ctx.credentialsFromForm()), browser);
  account.checkin_selector_inherited = true;
  assert.equal(ctx.advancedValue(account, "checkin_success_selector"), "");
});

test("account card grid is isolated from shared single-column resource lists", () => {
  const css = fs.readFileSync(path.join(staticDir, "app.css"), "utf8");
  assert.match(css, /\.accounts-list\s*\{\s*display:\s*grid;\s*grid-template-columns:\s*minmax\(0, 1fr\)/);
  assert.match(css, /#accounts-list\s*\{\s*grid-template-columns:\s*repeat\(3, minmax\(0, 1fr\)\)/);
  assert.match(css, /@media \(max-width: 1023px\)\s*\{\s*#accounts-list\s*\{\s*grid-template-columns:\s*repeat\(2, minmax\(0, 1fr\)\)/);
  assert.match(css, /#accounts-list > :not\(\.account-card\)\s*\{\s*grid-column:\s*1 \/ -1;/);
  assert.match(css, /#accounts-list \.account-actions--grid/);
  assert.match(css, /@media \(max-width: 580px\)[\s\S]*?\.resource-card \.account-actions--grid, \.resource-card \.account-actions--inline\s*\{[\s\S]*?grid-template-columns:\s*repeat\(5, minmax\(0, 1fr\)\)/);
  assert.match(css, /@media \(max-width: 580px\)[\s\S]*?#accounts-list \.account-actions--grid\s*\{\s*grid-template-columns:\s*repeat\(2, minmax\(0, 1fr\)\)/);
  assert.match(indexHTML, /id="llm-list" class="accounts-list"/);
  assert.match(indexHTML, /id="proxies-list" class="accounts-list"/);
  assert.match(indexHTML, /id="notify-list" class="accounts-list"/);
});

test("opening system settings loads models, proxies, and notification channels", async () => {
  const tabs = ["accounts-panel", "system-panel", "traces-panel"].map((id) => {
    const tab = makeNode("button");
    tab.dataset.tab = id;
    return tab;
  });
  const panels = tabs.map((tab) => Object.assign(makeNode("section"), { id: tab.dataset.tab }));
  const nodes = new Map();
  const getNode = (selector) => {
    if (!nodes.has(selector)) nodes.set(selector, makeNode("div"));
    return nodes.get(selector);
  };
  const requests = [];
  const document = {
    querySelector: getNode,
    querySelectorAll(selector) {
      if (selector === "[data-tab]") return tabs;
      if (selector === ".tab-panel") return panels;
      if (selector === "[data-add]") return [];
      return [];
    },
    createElement: (tag) => makeNode(tag),
  };
  getNode("#traces-filter").addEventListener = () => {};
  getNode("[data-close-image]").addEventListener = () => {};
  vm.runInNewContext(adminJS, {
    console, Date, Number, Boolean, Headers,
    Event: class { constructor(type) { this.type = type; } },
    sessionStorage: { getItem: () => "session-token" },
    consoleDialogs: { rememberListFocus: () => () => {}, open() {}, busy: () => () => true, saveError() {}, confirmDelete: async () => true },
    document,
    window: { addEventListener() {}, dispatchEvent() {} },
    fetch: async (url) => {
      requests.push(url);
      return { status: 200, ok: true, json: async () => ({ llm_providers: [], proxies: [], notify_channels: [] }) };
    },
  });
  tabs[1].listeners.get("click")[0]();
  for (let i = 0; i < 30; i += 1) await Promise.resolve();
  assert.deepEqual(requests.sort(), ["/api/v1/llm-providers", "/api/v1/notify-channels", "/api/v1/proxies"].sort());
  assert.deepEqual(panels.map((panel) => panel.hidden), [true, false, true]);
  assert.deepEqual(tabs.map((tab) => tab.className.includes("active")), [false, true, false]);
  assert.equal(tabs[1].getAttribute("aria-current"), "page");
  assert.equal(tabs[0].getAttribute("aria-current"), null);
});

test("trace images load from the authenticated endpoint only after expansion", () => {
  assert.match(adminJS, /card\.addEventListener\('toggle'/);
  assert.match(adminJS, /challenge-traces\/\$\{trace\.id\}\/screenshot/);
  assert.doesNotMatch(adminJS, /trace\.screenshot_data_url/);
});

test("VLM configuration fetches available models before enabling selection", () => {
  assert.match(adminJS, /api\('llm-models'/);
  assert.match(adminJS, /model\.disabled = false/);
  assert.match(adminJS, /config: \{ base_url: val\('base_url'\), model: val\('model'\) \}/);
});

test("creating a proxy in admin.js omits account_id and notifies app.js to refresh proxy options", async () => {
  const requests = [];
  const env = createAdminEnv(async (url, opts) => {
    requests.push({ url, method: opts.method || "GET", body: opts.body ? JSON.parse(opts.body) : null });
    if (url === "/api/v1/proxies" && (opts.method || "GET") === "GET") {
      return { ok: true, status: 200, json: async () => ({ proxies: [] }) };
    }
    return { ok: true, status: 201, json: async () => ({ id: 1 }) };
  });

  env.addProxyBtn.click();
  const inputs = collectInputs(env.resourceFields);
  assert.equal(inputs.has("account_id"), false, "add-proxy modal must not render global account_id field");
  assert.match(collectText(env.resourceFields), /代理不会全局自动生效/);

  inputs.get("name").value = "代理A";
  inputs.get("enabled").checked = true;
  inputs.get("url").value = "http://127.0.0.1:7892";
  inputs.get("priority").value = "1";

  env.resourceForm.dispatchEvent({ type: "submit", preventDefault() {} });
  await env.flush();

  const post = requests.find((r) => r.method === "POST");
  assert.ok(post, "expected POST /api/v1/proxies request");
  assert.equal("account_id" in post.body, false, "creating a proxy must not send global account_id");
  assert.equal(post.body.name, "代理A");
  assert.equal(post.body.url, "http://127.0.0.1:7892");
  assert.ok(env.dispatchedEvents.includes("ach:proxies-updated"), "expected ach:proxies-updated event");
});

test("proxy list displays explicit bindings clearly and allows unbinding legacy account_id", async () => {
  const requests = [];
  const items = [
    { id: 1, name: "unbound-p", url: "http://127.0.0.1:7892", enabled: true, healthy: false, failure_count: 3, priority: 0, bound_accounts: [] },
    { id: 2, name: "bound-p", url: "http://127.0.0.1:7893", enabled: true, healthy: true, failure_count: 0, priority: 1, bound_accounts: ["agentrouter_5ifish"] },
    { id: 3, name: "legacy-p", url: "http://127.0.0.1:7894", enabled: true, healthy: true, failure_count: 0, priority: 2, account_id: 5, bound_accounts: [] },
  ];
  const env = createAdminEnv(async (url, opts) => {
    requests.push({ url, method: opts.method || "GET", body: opts.body ? JSON.parse(opts.body) : null });
    if (url === "/api/v1/proxies" && (opts.method || "GET") === "GET") {
      return { ok: true, status: 200, json: async () => ({ proxies: items }) };
    }
    return { ok: true, status: 200, json: async () => ({ id: 3 }) };
  });

  env.proxiesTabBtn.click();
  await env.flush();

  const listText = collectText(env.getNode("#proxies-list"));
  assert.match(listText, /未绑定账号（仅在账号编辑页手动绑定后生效）/);
  assert.match(listText, /已绑定账号：agentrouter_5ifish/);
  assert.match(listText, /旧版单账号绑定 #5/);

  // Open edit dialog for legacy-p (3rd card) and uncheck keep_legacy_account -> submits account_id: 0.
  const cards = env.getNode("#proxies-list").children;
  const legacyEditBtn = cards[2].querySelectorAll("button").find((b) => b.textContent === "编辑");
  assert.ok(legacyEditBtn, "expected edit button on legacy proxy card");
  legacyEditBtn.click();

  const inputs = collectInputs(env.resourceFields);
  assert.ok(inputs.has("keep_legacy_account"), "editing a legacy proxy must expose legacy unbind toggle");
  assert.equal(inputs.get("keep_legacy_account").checked, true);
  inputs.get("keep_legacy_account").checked = false;

  env.resourceForm.dispatchEvent({ type: "submit", preventDefault() {} });
  await env.flush();

  const put = requests.find((r) => r.method === "PUT");
  assert.ok(put, "expected PUT /api/v1/proxies/3 request");
  assert.equal(put.body.account_id, 0, "unchecking keep_legacy_account must send account_id=0");
});

test("persistent browser login takeover has authenticated ticket, live controls, and stop/clear actions", () => {
  assert.match(indexHTML, /id="browser-takeover-dialog"/);
  assert.match(indexHTML, /id="browser-takeover-frame"/);
  assert.match(indexHTML, /id="browser-takeover-reconnect"/);
  assert.match(appJS, /\/api\/v1\/browser\/sessions\/\$\{account\.id\}\/ticket/);
  assert.match(appJS, /new WebSocket\(streamURL\)/);
  assert.match(appJS, /state\.connect = connect/);
  assert.match(appJS, /state\.connectionSequence/);
  assert.match(appJS, /closeBrowserTakeover\(state\)/);
  assert.match(appJS, /socketAbort\.abort\(\)/);
  assert.match(appJS, /persistentSession\.login_required \|\| persistentSession\.challenge/);
  assert.match(appJS, /browser-takeover-clear/);
  assert.match(appJS, /browser-takeover-stop/);
  assert.match(appJS, /browser-takeover-reconnect/);
  assert.match(appJS, /runCheckin\(account\.id\)/);
  assert.match(appJS, /persistentBrowserSessions = new Map\(browserSessions\.map/);
  assert.match(appJS, /await loadAccounts\(\);\s*await runCheckin\(account\.id\)/);
});
