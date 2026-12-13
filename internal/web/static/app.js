(() => {
  const tokenKey = "ach-session";
  const dialog = document.querySelector("#login-dialog");
  const loginForm = document.querySelector("#login-form");
  const loginError = document.querySelector("#login-error");
  const logoutButton = document.querySelector("#logout");
  const settingsForm = document.querySelector("#settings-form");
  const settingsMessage = document.querySelector("#settings-message");
  const accountsMessage = document.querySelector("#accounts-message");
  const accountsList = document.querySelector("#accounts-list");
  const accountDialog = document.querySelector("#account-dialog");
  const accountForm = document.querySelector("#account-form");
  const historyDialog = document.querySelector("#history-dialog");
  let schedule = { checkin_at: "09:00", jitter_minutes: 10, timezone: "Asia/Shanghai" };
  let proxies = [];

  function sessionToken() { return sessionStorage.getItem(tokenKey) || ""; }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body) headers.set("Content-Type", "application/json");
    if (sessionToken()) headers.set("Authorization", `Bearer ${sessionToken()}`);
    const response = await fetch(path, { ...options, headers, cache: "no-store" });
    const payload = response.status === 204 ? {} : await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(payload.error || `请求失败 (${response.status})`);
      error.status = response.status;
      throw error;
    }
    return payload;
  }

  function setAuthError(error) {
    if (error.status !== 401) return false;
    sessionStorage.removeItem(tokenKey);
    if (accountDialog.open) accountDialog.close();
    if (historyDialog.open) historyDialog.close();
    displayLogin("登录已失效，请重新验证。");
    return true;
  }

  async function refreshHealth() {
    try {
      await api("/api/v1/health");
      document.querySelector("#health-status").classList.remove("is-error");
      document.querySelector("#health-label").textContent = "服务正常";
    } catch {
      document.querySelector("#health-status").classList.add("is-error");
      document.querySelector("#health-label").textContent = "暂不可用";
    }
  }

  function displayLogin(message = "") {
    loginError.textContent = message;
    if (!dialog.open) dialog.showModal();
    logoutButton.hidden = true;
  }

  function button(label, className, onClick) {
    const result = document.createElement("button");
    result.type = "button";
    result.className = className;
    result.textContent = label;
    result.addEventListener("click", onClick);
    return result;
  }

  function renderAccount(account) {
    const card = document.createElement("article");
    card.className = "account-card";
    const header = document.createElement("div");
    header.className = "account-card-heading";
    const title = document.createElement("div");
    const name = document.createElement("h3");
    name.textContent = account.name;
    const subtitle = document.createElement("p");
    subtitle.className = "account-subtitle";
    subtitle.textContent = `${account.site_type.toUpperCase()} · ${account.auth_mode} · ${account.checkin_mode} · 代理 ${account.proxy_name || "直连"}`;
    title.append(name, subtitle);
    const status = document.createElement("span");
    status.className = `account-status ${account.status === "succeeded" ? "is-good" : account.status === "failed" || account.status === "challenge_required" ? "is-error" : ""}`;
    status.textContent = account.status || "pending";
    header.append(title, status);
    card.append(header);

    const facts = document.createElement("div");
    facts.className = "account-facts";
    const user = account.profile ? (account.profile.username || account.profile.email || "用户信息未知") : "尚未刷新";
    const balance = account.profile?.balance ? `${account.profile.balance} ${account.site_type === "sub2api" ? "USD" : "配额"}` : "—";
    const checkin = account.last_checkin_at ? new Date(account.last_checkin_at).toLocaleString() : "尚无记录";
    const subscription = account.profile?.metadata || {};
    const allowance = subscription.subscription_quota !== undefined ? `　·　订阅每日额度 ${subscription.subscription_quota} USD（已用 ${subscription.subscription_used_quota || "0"}）${subscription.subscription_expires_at ? `，到期 ${subscription.subscription_expires_at}` : ""}` : "";
    facts.textContent = `${user}　·　余额 ${balance}${allowance}　·　最近签到 ${checkin}`;
    card.append(facts);

    const health = document.createElement("div");
    health.className = "health-strip";
    health.setAttribute("aria-label", "过去 24 小时请求健康度，每格 30 分钟");
    const buckets = account.usage_stats?.health_24_hours || [];
    for (let i = 0; i < 48; i += 1) {
      const cell = document.createElement("span");
      const value = buckets[i] ?? 0;
      cell.className = `health-cell ${value >= 80 ? "is-healthy" : value > 0 ? "is-warning" : "is-idle"}`;
      cell.title = `${i + 1} 格：${value}%`;
      health.append(cell);
    }
    card.append(health);

    const modelList = document.createElement("p");
    modelList.className = "model-list";
    const models = account.models || [];
    modelList.textContent = models.length ? `可用模型：${models.slice(0, 8).join("、")}${models.length > 8 ? ` 等 ${models.length} 个` : ""}` : "可用模型：尚未采集";
    card.append(modelList);

    const actions = document.createElement("div");
    actions.className = "account-actions";
    actions.append(
      button("立即签到", "button button-primary", () => runCheckin(account.id)),
      button("刷新数据", "button button-quiet", () => refreshAccount(account.id)),
      button("签到历史", "button button-quiet", () => showLogs(account)),
      button("编辑", "button button-quiet", () => editAccount(account)),
      button("删除", "button button-quiet danger-button", () => deleteAccount(account)),
    );
    card.append(actions);
    if (account.last_error) {
      const error = document.createElement("p");
      error.className = "account-error";
      error.textContent = account.last_error;
      card.append(error);
    }
    return card;
  }

  async function loadAccounts() {
    try {
      const [result, proxyResult] = await Promise.all([api("/api/v1/accounts"), api("/api/v1/proxies")]);
      proxies = proxyResult.proxies || [];
      accountsList.replaceChildren();
      if (!result.accounts?.length) {
        const empty = document.createElement("p");
        empty.className = "empty-state";
        empty.textContent = "还没有账号，添加一个 NewAPI 或 Sub2API 账号开始使用。";
        accountsList.append(empty);
      } else {
        for (const account of result.accounts) accountsList.append(renderAccount(account));
      }
    } catch (error) {
      if (!setAuthError(error)) accountsMessage.textContent = error.message;
    }
  }

  async function loadDashboard() {
    try {
      const [settings, system] = await Promise.all([api("/api/v1/settings"), api("/api/v1/system/info")]);
      schedule = settings;
      settingsForm.elements.checkin_at.value = settings.checkin_at;
      settingsForm.elements.jitter_minutes.value = settings.jitter_minutes;
      settingsForm.elements.timezone.value = settings.timezone;
      document.querySelector("#version").textContent = system.version || "dev";
      document.querySelector("#providers").textContent = system.providers?.length ? system.providers.join(" · ") : "暂无注册";
      document.querySelector("#browser-status").textContent = system.browser?.status || "未知";
      if (dialog.open) dialog.close();
      logoutButton.hidden = false;
      await loadAccounts();
    } catch (error) {
      if (setAuthError(error)) return;
      settingsMessage.textContent = error.message;
    }
  }

  function credentialsFromForm() {
    const mode = accountForm.elements.auth_mode.value;
    const values = new FormData(accountForm);
    const credentials = {};
    const add = (key) => { const value = String(values.get(key) || "").trim(); if (value) credentials[key] = value; };
    if (mode === "token") { add("access_token"); add("user_id"); }
    if (mode === "password") { add("username"); add("password"); }
    if (mode === "cookie") { add("cookie"); add("refresh_cookie"); }
    if (mode === "oauth") { add("oauth_provider"); add("oauth_cookie"); }
    if (accountForm.elements.site_type.value === "sub2api") {
      for (const key of ["refresh_token", "totp_secret", "totp_code", "checkin_path", "checkin_page_path"]) add(key);
    }
    add('browser_token_storage_key');
    add('challenge_success_selector');
    return credentials;
  }

  function updateSiteFields() {
    const sub2api = accountForm.elements.site_type.value === "sub2api";
    accountForm.querySelectorAll(".sub2api-field").forEach((field) => { field.hidden = !sub2api; });
    accountForm.elements.checkin_mode.querySelector('[value="browser_action"]').disabled = false;
  }

  function populateProxyOptions(selected) {
    const select = accountForm.elements.proxy_id;
    select.replaceChildren();
    const direct = document.createElement("option");
    direct.value = "";
    direct.textContent = "直连（不使用代理）";
    select.append(direct);
    for (const proxy of proxies) {
      const option = document.createElement("option");
      option.value = String(proxy.id);
      option.textContent = `${proxy.name}${proxy.enabled === false ? "（已禁用）" : ""}`;
      select.append(option);
    }
    const wanted = selected ? String(selected) : "";
    select.value = wanted;
    if (select.value !== wanted) select.value = "";
  }

  function showAccountEditor(account = null) {
    accountForm.reset();
    accountForm.elements.id.value = account?.id || "";
    accountForm.elements.name.value = account?.name || "";
    accountForm.elements.site_type.value = account?.site_type || "newapi";
    accountForm.elements.base_url.value = account?.base_url || "";
    accountForm.elements.auth_mode.value = account?.auth_mode || "token";
    accountForm.elements.checkin_mode.value = account?.checkin_mode || "api";
    accountForm.elements.checkin_at.value = account?.checkin_at || schedule.checkin_at;
    accountForm.elements.jitter_minutes.value = account?.jitter_minutes ?? schedule.jitter_minutes;
    accountForm.elements.timezone.value = account?.timezone || schedule.timezone;
    accountForm.elements.enabled.checked = account?.enabled ?? true;
    accountForm.elements.oauth_provider.value = "github";
    accountForm.querySelectorAll(".auth-field").forEach((field) => {
      field.hidden = field.dataset.auth !== accountForm.elements.auth_mode.value;
    });
    document.querySelector("#account-editor-title").textContent = account ? "编辑签到账号" : "添加签到账号";
    document.querySelector("#account-form-message").textContent = "";
    document.querySelector("#probe-message").textContent = "";
    populateProxyOptions(account?.proxy_id || 0);
    updateSiteFields();
    accountDialog.showModal();
  }

  function editAccount(account) { showAccountEditor(account); }

  async function runCheckin(id) {
    accountsMessage.textContent = "正在创建签到任务…";
    try {
      const job = await api(`/api/v1/accounts/${id}/checkin`, { method: "POST" });
      accountsMessage.textContent = `任务 ${job.id} 已提交。`;
      for (let i = 0; i < 80; i += 1) {
        await new Promise((resolve) => window.setTimeout(resolve, 1000));
        const current = await api(`/api/v1/jobs/${encodeURIComponent(job.id)}`);
        if (["succeeded", "failed", "challenge_required"].includes(current.status)) {
          accountsMessage.textContent = current.status === "succeeded" ? `签到完成：${current.message || "成功"}` : `签到状态：${current.status}。${current.error || ""}`;
          await loadAccounts();
          return;
        }
      }
      accountsMessage.textContent = `任务 ${job.id} 仍在排队或执行中。`;
    } catch (error) {
      if (!setAuthError(error)) accountsMessage.textContent = error.message;
    }
  }

  async function refreshAccount(id) {
    accountsMessage.textContent = "正在更新余额、模型与用量…";
    try {
      await api(`/api/v1/accounts/${id}/refresh`, { method: "POST" });
      accountsMessage.textContent = "账号数据已更新。";
      await loadAccounts();
    } catch (error) {
      if (!setAuthError(error)) accountsMessage.textContent = error.message;
    }
  }

  async function showLogs(account) {
    document.querySelector("#history-title").textContent = `${account.name} · 最近 30 天签到记录`;
    const content = document.querySelector("#history-content");
    content.textContent = "正在加载…";
    historyDialog.showModal();
    try {
      const result = await api(`/api/v1/accounts/${account.id}/logs`);
      content.textContent = result.logs?.length ? result.logs.map((log) => `${new Date(log.checked_in_at).toLocaleString()}  ${log.status}  ${log.message || ""}`).join("\n") : "近 30 天暂无签到记录。";
    } catch (error) {
      content.textContent = error.message;
      setAuthError(error);
    }
  }

  async function deleteAccount(account) {
    if (!window.confirm(`确定删除账号“${account.name}”及其加密凭证和历史记录吗？`)) return;
    try {
      await api(`/api/v1/accounts/${account.id}`, { method: "DELETE" });
      accountsMessage.textContent = "账号已删除。";
      await loadAccounts();
    } catch (error) {
      if (!setAuthError(error)) accountsMessage.textContent = error.message;
    }
  }

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    loginError.textContent = "";
    const secret = loginForm.elements.secret.value;
    const buttonEl = loginForm.querySelector("button[type=submit]");
    buttonEl.disabled = true;
    try {
      const result = await api("/api/v1/auth/login", { method: "POST", body: JSON.stringify({ admin_token: secret, password: secret }) });
      sessionStorage.setItem(tokenKey, result.token);
      loginForm.reset();
      await loadDashboard();
    } catch {
      loginError.textContent = "登录失败，请检查管理员密码或令牌。";
    } finally {
      buttonEl.disabled = false;
    }
  });

  settingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    settingsMessage.textContent = "正在保存…";
    const values = new FormData(settingsForm);
    const buttonEl = settingsForm.querySelector("button[type=submit]");
    buttonEl.disabled = true;
    try {
      schedule = await api("/api/v1/settings", { method: "PUT", body: JSON.stringify({ checkin_at: values.get("checkin_at"), jitter_minutes: Number(values.get("jitter_minutes")), timezone: values.get("timezone") }) });
      settingsForm.elements.checkin_at.value = schedule.checkin_at;
      settingsForm.elements.jitter_minutes.value = schedule.jitter_minutes;
      settingsForm.elements.timezone.value = schedule.timezone;
      settingsMessage.textContent = "排程已保存并应用到账号。";
      await loadAccounts();
    } catch (error) {
      if (!setAuthError(error)) settingsMessage.textContent = error.message;
    } finally {
      buttonEl.disabled = false;
    }
  });

  accountForm.elements.site_type.addEventListener("change", updateSiteFields);
  accountForm.elements.auth_mode.addEventListener("change", () => {
    accountForm.querySelectorAll(".auth-field").forEach((field) => { field.hidden = field.dataset.auth !== accountForm.elements.auth_mode.value; });
  });
  accountForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const values = new FormData(accountForm);
    const id = values.get("id");
    const payload = {
      name: values.get("name"), site_type: values.get("site_type"), base_url: values.get("base_url"),
      enabled: accountForm.elements.enabled.checked, auth_mode: values.get("auth_mode"), checkin_mode: values.get("checkin_mode"),
      checkin_at: values.get("checkin_at"), jitter_minutes: Number(values.get("jitter_minutes")), timezone: values.get("timezone"),
      proxy_id: Number(values.get("proxy_id") || 0),
      credentials: credentialsFromForm(),
    };
    const submit = accountForm.querySelector("button[type=submit]");
    submit.disabled = true;
    try {
      await api(id ? `/api/v1/accounts/${id}` : "/api/v1/accounts", { method: id ? "PUT" : "POST", body: JSON.stringify(payload) });
      accountDialog.close();
      accountsMessage.textContent = "账号已保存。";
      await loadAccounts();
    } catch (error) {
      if (!setAuthError(error)) document.querySelector("#account-form-message").textContent = error.message;
    } finally {
      submit.disabled = false;
    }
  });

  document.querySelector("#probe-site").addEventListener("click", async () => {
    const message = document.querySelector("#probe-message");
    message.textContent = "正在探测…";
    try {
      const result = await api("/api/v1/providers/probe", { method: "POST", body: JSON.stringify({ site_type: accountForm.elements.site_type.value, base_url: accountForm.elements.base_url.value, proxy_id: Number(accountForm.elements.proxy_id.value || 0) }) });
      const capabilities = result.capabilities || {};
      message.textContent = `探测成功${capabilities.legacy ? "（legacy 兼容模式）" : capabilities.version ? `（${capabilities.version}）` : ""}：签到 ${capabilities.check_in ? "可尝试" : "关闭"} · OAuth ${capabilities.oauth_providers?.join(" / ") || (capabilities.oauth ? "支持" : "未启用")} · Turnstile ${capabilities.turnstile ? "检测到" : "未检测到"}`;
    } catch (error) {
      if (!setAuthError(error)) message.textContent = error.message;
    }
  });

  document.querySelector("#add-account").addEventListener("click", () => showAccountEditor());
  document.querySelector("#close-account").addEventListener("click", () => accountDialog.close());
  document.querySelector("#close-history").addEventListener("click", () => historyDialog.close());
  document.querySelector("#run-all").addEventListener("click", async () => {
    accountsMessage.textContent = "正在提交全量签到任务…";
    try {
      const result = await api("/api/v1/checkin/run-all", { method: "POST" });
      accountsMessage.textContent = `已提交 ${result.jobs?.length || 0} 个签到任务。`;
      await loadAccounts();
    } catch (error) {
      if (!setAuthError(error)) accountsMessage.textContent = error.message;
    }
  });
  logoutButton.addEventListener("click", () => { sessionStorage.removeItem(tokenKey); window.dispatchEvent(new Event('ach:expired')); displayLogin(); });
  window.addEventListener('ach:expired', () => { setAuthError({ status: 401 }); });

  refreshHealth();
  if (sessionToken()) loadDashboard();
  else displayLogin();
})();
