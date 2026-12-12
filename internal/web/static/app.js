(() => {
  const tokenKey = "ach-session";
  const dialog = document.querySelector("#login-dialog");
  const loginForm = document.querySelector("#login-form");
  const loginError = document.querySelector("#login-error");
  const logoutButton = document.querySelector("#logout");
  const settingsForm = document.querySelector("#settings-form");
  const settingsMessage = document.querySelector("#settings-message");
  const healthStatus = document.querySelector("#health-status");

  function sessionToken() {
    return sessionStorage.getItem(tokenKey) || "";
  }

  async function api(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (options.body) headers.set("Content-Type", "application/json");
    if (sessionToken()) headers.set("Authorization", `Bearer ${sessionToken()}`);
    const response = await fetch(path, { ...options, headers, cache: "no-store" });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const error = new Error(payload.error || `请求失败 (${response.status})`);
      error.status = response.status;
      throw error;
    }
    return payload;
  }

  async function refreshHealth() {
    try {
      await api("/api/v1/health");
      healthStatus.classList.remove("is-error");
      document.querySelector("#health-label").textContent = "服务正常";
    } catch {
      healthStatus.classList.add("is-error");
      document.querySelector("#health-label").textContent = "暂不可用";
    }
  }

  function displayLogin(message = "") {
    loginError.textContent = message;
    if (!dialog.open) dialog.showModal();
    logoutButton.hidden = true;
  }

  async function loadDashboard() {
    try {
      const [settings, system] = await Promise.all([
        api("/api/v1/settings"),
        api("/api/v1/system/info"),
      ]);
      settingsForm.elements.checkin_at.value = settings.checkin_at;
      settingsForm.elements.jitter_minutes.value = settings.jitter_minutes;
      settingsForm.elements.timezone.value = settings.timezone;
      document.querySelector("#version").textContent = system.version || "dev";
      document.querySelector("#providers").textContent = system.providers?.length
        ? system.providers.join(" · ")
        : "暂无注册";
      if (dialog.open) dialog.close();
      logoutButton.hidden = false;
    } catch (error) {
      if (error.status === 401) {
        sessionStorage.removeItem(tokenKey);
        displayLogin("登录已失效，请重新验证。");
      } else {
        settingsMessage.textContent = error.message;
      }
    }
  }

  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    loginError.textContent = "";
    const secret = loginForm.elements.secret.value;
    const button = loginForm.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      const result = await api("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ admin_token: secret, password: secret }),
      });
      sessionStorage.setItem(tokenKey, result.token);
      loginForm.reset();
      await loadDashboard();
    } catch {
      loginError.textContent = "登录失败，请检查管理员密码或令牌。";
    } finally {
      button.disabled = false;
    }
  });

  settingsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    settingsMessage.textContent = "正在保存…";
    const values = new FormData(settingsForm);
    const button = settingsForm.querySelector("button[type=submit]");
    button.disabled = true;
    try {
      const settings = await api("/api/v1/settings", {
        method: "PUT",
        body: JSON.stringify({
          checkin_at: values.get("checkin_at"),
          jitter_minutes: Number(values.get("jitter_minutes")),
          timezone: values.get("timezone"),
        }),
      });
      settingsForm.elements.checkin_at.value = settings.checkin_at;
      settingsForm.elements.jitter_minutes.value = settings.jitter_minutes;
      settingsForm.elements.timezone.value = settings.timezone;
      settingsMessage.textContent = "设置已保存。";
    } catch (error) {
      if (error.status === 401) {
        sessionStorage.removeItem(tokenKey);
        displayLogin("登录已失效，请重新验证。");
      } else {
        settingsMessage.textContent = error.message;
      }
    } finally {
      button.disabled = false;
    }
  });

  logoutButton.addEventListener("click", () => {
    sessionStorage.removeItem(tokenKey);
    displayLogin();
  });

  refreshHealth();
  if (sessionToken()) loadDashboard();
  else displayLogin();
})();
