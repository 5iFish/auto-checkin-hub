(() => {
  'use strict';
  const resources = {
    llm: { path: 'llm-providers', key: 'llm_providers', title: '视觉模型' },
    proxies: { path: 'proxies', key: 'proxies', title: '代理' },
    notify: { path: 'notify-channels', key: 'notify_channels', title: '通知渠道' },
  };
  const dialog = document.querySelector('#resource-dialog');
  const form = document.querySelector('#resource-form');
  const fields = document.querySelector('#resource-fields');
  let editing = null;
  async function api(path, options = {}) {
    const requestToken = sessionStorage.getItem('ach-session');
    const headers = new Headers({ Authorization: `Bearer ${requestToken || ''}` });
    if (options.body) headers.set('Content-Type', 'application/json');
    const response = await fetch(`/api/v1/${path}`, { ...options, headers, cache: 'no-store' });
    const data = response.status === 204 ? {} : await response.json();
    if (response.status === 401 && requestToken === sessionStorage.getItem('ach-session')) { window.dispatchEvent(new Event('ach:expired')); }
    if (!response.ok) throw new Error(data.error || `请求失败 (${response.status})`);
    return data;
  }
  function el(tag, text, className = '') {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    node.className = className;
    return node;
  }
  function action(label, callback, extraClass = '') {
    const node = el('button', label, `button button-quiet${extraClass ? ` ${extraClass}` : ''}`); node.type = 'button';
    node.addEventListener('click', () => {
      const pending = callback();
      if (pending && typeof pending.then === 'function' && !document.querySelector('dialog[open]')) {
        node.disabled = true;
        pending.finally(() => { node.disabled = false; });
      }
    });
    return node;
  }
  function proxyBindingSummary(item) {
    const bindings = [];
    if (item.bound_accounts?.length) bindings.push(`已绑定账号：${item.bound_accounts.join('、')}`);
    if (item.account_id) bindings.push(`旧版单账号绑定 #${item.account_id}`);
    return bindings.length ? bindings.join(' · ') : '未绑定账号（仅在账号编辑页手动绑定后生效）';
  }
  async function load(kind) {
    const spec = resources[kind]; const list = document.querySelector(`#${kind}-list`);
    const message = document.querySelector(`#${kind}-message`);
    try {
      const data = await api(spec.path);
      const restore = consoleDialogs.rememberListFocus(list, document.querySelector(`[data-add="${kind}"]`));
      list.replaceChildren(); message.textContent = '';
      const items = data[spec.key] || [];
      if (kind === 'llm') {
        let activeFound = false;
        for (const item of items) {
          if (!item.enabled) continue;
          if (activeFound) item.enabled = false;
          else activeFound = true;
        }
      }
      for (const item of items) {
        const card = el('article', undefined, 'account-card account-card--split resource-card');
        const main = el('div', undefined, 'account-main');
        const heading = el('div', undefined, 'account-card-heading');
        const titleGroup = el('div', undefined, 'account-title-group');
        titleGroup.append(el('h3', item.name));
        const badges = el('div', undefined, 'resource-badges');
        badges.append(el('span', item.enabled ? '已启用' : '已停用', `account-status ${item.enabled ? 'is-good' : 'is-muted'}`));
        if (kind === 'proxies' && !item.healthy) {
          badges.append(el('span', '连接异常', 'account-status is-error'));
        }
        heading.append(titleGroup, badges);
        const detail = kind === 'llm' ? `模型 ${item.config?.model || '未配置'} · ${item.config?.base_url || '未配置'} · 优先级 ${item.priority}`
          : kind === 'proxies' ? `${item.url} · ${proxyBindingSummary(item)} · 优先级 ${item.priority} · ${item.healthy ? '可用' : '连接失败，请检查'}（失败 ${item.failure_count} 次）`
            : `${item.type} · 敏感配置仅显示已配置状态`;
        main.append(heading, el('p', detail, 'account-facts'));

        const actions = el('div', undefined, 'account-actions account-actions--inline');
        actions.setAttribute('role', 'group');
        actions.setAttribute('aria-label', `${item.name} 操作`);
        if (kind !== 'proxies') actions.append(action(kind === 'llm' ? '视觉自检' : '测试推送', async () => {
          message.textContent = '测试中…';
          try { await api(`${spec.path}/${item.id}/test`, { method: 'POST' }); message.textContent = kind === 'llm' ? '连通性及双图视觉自检通过。' : '测试通知已发送。'; }
          catch (error) { message.textContent = error.message; }
        }, 'button-soft'));
        actions.append(action('编辑', () => edit(kind, item)), action('删除', async () => {
          if (!await consoleDialogs.confirmDelete(spec.title, `将永久删除“${item.name}”及其配置。此操作无法撤销。`)) return;
          try { await api(`${spec.path}/${item.id}`, { method: 'DELETE' }); if (kind === 'proxies') window.dispatchEvent(new Event('ach:proxies-updated')); await load(kind); }
          catch (error) { message.textContent = error.message; }
        }, 'danger-button'));
        actions.querySelectorAll('button').forEach((button, index) => {
          button.dataset.focusKey = `${kind}-${item.id}-${index}`;
        });
        card.append(main, actions); list.append(card);
      }
      if (!list.children.length) list.append(el('p', `暂无${spec.title}，点击上方按钮添加。`, 'empty-state'));
      restore();
    } catch (error) { message.textContent = error.message; }
  }
  function field(name, label, value = '', type = 'text', options = null) {
    const wrap = el('label', undefined, 'field'); wrap.append(el('span', label));
    const input = document.createElement(options ? 'select' : type === 'textarea' ? 'textarea' : 'input');
    input.name = name;
    if (options) for (const [key, title] of options) { const option = el('option', title); option.value = key; input.append(option); }
    else if (type !== 'textarea') input.type = type;
    if (type === 'checkbox') input.checked = Boolean(value); else input.value = value ?? '';
    if (type === 'password') input.autocomplete = 'new-password';
    if (type === 'number') { input.step = '1'; input.min = '0'; }
    if (type === 'checkbox') {
      wrap.className = 'checkbox-field';
      wrap.prepend(input);
    } else wrap.append(input);
    fields.append(wrap); return input;
  }
  function edit(kind, item = {}) {
    editing = { kind, item }; fields.replaceChildren();
    document.querySelector('#resource-title').textContent = `${item.id ? '编辑' : '添加'}${resources[kind].title}`;
    document.querySelector('#resource-message').textContent = '';
    const name = field('name', '名称', item.name);
    name.required = true;
    name.autofocus = true;
    field('enabled', '启用', item.enabled ?? true, 'checkbox');
    if (kind === 'llm') {
      const baseURL = field('base_url', 'OpenAI 兼容服务地址', item.config?.base_url, 'url'); baseURL.required = true;
      const apiKey = field('api_key', item.id ? 'API Key（留空使用已保存密钥）' : 'API Key', '', 'password');
      apiKey.required = !item.id;
      apiKey.placeholder = item.api_key_masked || '仅发送到模型目录查询接口，不会回显';
      const fetchButton = action('获取模型列表', async () => {
        const message = document.querySelector('#resource-message'); message.textContent = '正在验证服务并读取模型…';
        try {
          const result = await api('llm-models', { method: 'POST', body: JSON.stringify({ base_url: baseURL.value, api_key: apiKey.value, provider_id: item.id || 0 }) });
          const model = fields.querySelector('[name="model"]'); model.replaceChildren();
          for (const name of result.models || []) { const option = document.createElement('option'); option.value = name; option.textContent = name; model.append(option); }
          model.disabled = false; if (item.config?.model && [...model.options].some(option => option.value === item.config.model)) model.value = item.config.model;
          message.textContent = `${model.options.length} 个模型已加载，请选择后保存。`;
        } catch (error) { message.textContent = error.message; }
      }, 'button-soft');
      fetchButton.classList.add('field-wide'); fields.append(fetchButton);
      const model = field('model', '已验证模型'); model.required = true; model.disabled = true;
      if (item.config?.model) { const option = document.createElement('option'); option.value = item.config.model; option.textContent = `请重新获取列表验证（现有：${item.config.model}）`; model.append(option); }
    } else if (kind === 'proxies') {
      field('url', 'HTTP(S) / SOCKS5 代理地址', item.url, 'url').required = true;
      field('username', '用户名（留空保留）', '', 'password');
      field('password', '密码（留空保留）', '', 'password');
      field('priority', '排序优先级', item.priority || 0, 'number');
      if (item.account_id) {
        const keepLegacy = field('keep_legacy_account', `保留旧版单账号绑定（账号 #${item.account_id}，取消勾选则解绑）`, true, 'checkbox');
        keepLegacy.closest?.('.checkbox-field')?.classList?.add('field-wide');
      }
      fields.append(el('p', '代理不会全局自动生效；保存后请在「账号与签到」中编辑目标账号并选择专属代理，未绑定代理的账号一律直连。', 'security-note field-wide'));
    } else {
      const type = field('type', '渠道类型', item.type || 'telegram', 'text', [['telegram', 'Telegram Bot'], ['feishu', '飞书机器人'], ['wecom', '企业微信机器人'], ['webhook', '通用 Webhook']]);
      if (item.id) type.disabled = true;
      const mark = fields.children.length;
      const channelFields = () => {
        while (fields.children.length > mark) fields.lastChild.remove();
        const config = item.config || {};
        if (type.value === 'telegram') {
          field('bot_token', 'Bot Token（留空保留）', '', 'password');
          field('chat_id', 'Chat ID', config.chat_id).required = true;
          field('api_base_url', '自定义 API Base URL（可选）', config.api_base_url, 'url');
        } else {
          field('webhook_url', 'Webhook URL（加密，留空保留）', '', 'password');
          if (type.value === 'feishu') field('signing_secret', '签名密钥（可选）', '', 'password');
          if (type.value === 'webhook') {
            field('headers_json', '自定义 Header JSON（加密，可选）', '', 'textarea');
            field('hmac_secret', 'HMAC-SHA256 密钥（可选）', '', 'password');
            field('hmac_header', '签名 Header 名称', config.hmac_header || 'X-Ach-Signature');
          }
        }
      };
      type.addEventListener('change', channelFields); channelFields();
    }
    consoleDialogs.open(dialog);
  }
  form.addEventListener('submit', async (event) => {
    event.preventDefault(); const { kind, item } = editing; const spec = resources[kind];
    const val = (name) => form.elements.namedItem(name)?.value || '';
    const data = { name: val('name'), enabled: form.elements.enabled.checked };
    if (kind === 'llm') Object.assign(data, { provider_type: 'openai-compatible', config: { base_url: val('base_url'), model: val('model') }, api_key: val('api_key'), priority: 0, enabled: true });
    else if (kind === 'proxies') {
      Object.assign(data, { url: val('url'), username: val('username'), password: val('password'), priority: Number(val('priority')) });
      if (item.account_id) {
        data.account_id = form.elements.namedItem('keep_legacy_account')?.checked ? item.account_id : 0;
      }
    }
    else {
      data.type = val('type'); data.config = {}; data.secrets = {};
      for (const name of ['chat_id', 'api_base_url', 'hmac_header']) if (val(name)) data.config[name] = val(name);
      for (const name of ['bot_token', 'webhook_url', 'signing_secret', 'hmac_secret', 'headers_json']) if (val(name)) data.secrets[name] = val(name);
    }
    const current = consoleDialogs.busy(form, true);
    try {
      await api(`${spec.path}${item.id ? `/${item.id}` : ''}`, { method: item.id ? 'PUT' : 'POST', body: JSON.stringify(data) });
      if (kind === 'proxies') window.dispatchEvent(new Event('ach:proxies-updated'));
      if (current()) dialog.close();
      await load(kind);
    } catch (error) {
      if (current()) consoleDialogs.saveError(form, error.message);
    } finally {
      if (current()) consoleDialogs.busy(form, false);
    }
  });
  async function traces() {
    const id = document.querySelector('#traces-filter').elements.account_id.value;
    const list = document.querySelector('#traces-list'); const message = document.querySelector('#traces-message');
    try {
      const data = await api(`challenge-traces?limit=100${id ? `&account_id=${encodeURIComponent(id)}` : ''}`);
      const preferences = await api('preferences');
      list.replaceChildren(); message.textContent = '';
      for (const trace of data.challenge_traces || []) {
        const meta = trace.metadata || {}; const card = el('details', undefined, 'account-card');
        const parts = [
          new Date(trace.created_at).toLocaleString(),
          `账号 #${trace.account_id || '已删除'}`,
          trace.challenge_type,
          `运行 ${meta.round ?? '—'}`,
          `步骤 ${meta.step ?? '—'} / ${meta.action || '—'}`,
          trace.status,
        ];
        if (meta.engine) parts.push(`引擎 ${meta.engine}`);
        if (meta.evidence_level) parts.push(`证据 ${meta.evidence_level}`);
        parts.push(`${meta.duration_ms ?? 0} ms`);
        card.append(el('summary', parts.join(' · ')));
        if (meta.evidence_summary) {
          card.append(el('p', `证据摘要（脱敏）：${meta.evidence_summary}`, 'trace-evidence'));
        }
        card.append(el('pre', JSON.stringify(meta, null, 2), 'history-content'));
        if (trace.has_screenshot) {
          const image = document.createElement('img'); image.alt = '当前步骤的脱敏截图，点击放大'; image.className = 'audit-image'; image.tabIndex = 0; image.setAttribute('role', 'button');
          let loaded = false;
          card.addEventListener('toggle', async () => {
            if (!card.open || loaded) return;
            image.alt = '正在读取脱敏截图';
            try { image.src = (await api(`challenge-traces/${trace.id}/screenshot`)).screenshot_data_url; loaded = true; image.alt = '当前步骤的脱敏截图，点击放大'; }
            catch (error) { image.alt = error.message; }
          });
          const enlarge = () => { const dialog = document.querySelector('#trace-image-dialog'); dialog.querySelector('img').src = image.src; dialog.showModal(); };
          image.addEventListener('click', enlarge); image.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); enlarge(); } }); card.append(image);
        } else {
          card.append(el('p', preferences.retain_redacted_screenshots ? '此步骤未采集或未能保存截图。' : '未开启脱敏截图保留，因此此步骤没有截图。', 'empty-state'));
        }
        list.append(card);
      }
      if (!list.children.length) list.append(el('p', '暂无审计记录。只有触发浏览器交互时才产生记录。', 'empty-state'));
    } catch (error) { message.textContent = error.message; }
  }
  document.querySelector('#traces-filter').addEventListener('submit', (event) => { event.preventDefault(); traces(); });
  document.querySelector('[data-close-image]').addEventListener('click', () => document.querySelector('#trace-image-dialog').close());
  document.querySelectorAll('[data-add]').forEach((node) => node.addEventListener('click', () => edit(node.dataset.add)));
  document.querySelectorAll('[data-tab]').forEach((node) => node.addEventListener('click', () => {
    document.querySelectorAll('.tab-panel').forEach((panel) => { panel.hidden = panel.id !== node.dataset.tab; });
    document.querySelectorAll('[data-tab]').forEach((tab) => { tab.classList.toggle('active', tab === node); if (tab === node) tab.setAttribute('aria-current', 'page'); else tab.removeAttribute('aria-current'); });
    if (node.dataset.tab === 'automation-panel') { load('llm'); load('proxies'); }
    if (node.dataset.tab === 'notify-panel') load('notify');
    if (node.dataset.tab === 'traces-panel') traces();
  }));
  window.addEventListener('ach:expired', () => { if (dialog.open) dialog.close(); form.reset(); });
})();
