// Native dialogs keep the rest of the page inert. Reserve only the width of
// a real page scrollbar, so locking the root won't leave an undimmed gutter.
const consoleDialogs = (() => {
  const root = document.documentElement;
  const confirmation = document.querySelector('#confirm-dialog');
  const submissions = new WeakMap();
  let page;

  function open(dialog, opener = document.activeElement) {
    if (dialog.open) return;
    if (!page) {
      page = { x: window.scrollX, y: window.scrollY };
      root.style.setProperty('--scroll-gap', (window.innerWidth - root.clientWidth) + 'px');
      root.classList.add('dialog-open');
    }
    const form = dialog.querySelector('form');
    if (form && submissions.has(form)) busy(form, false);
    form?.querySelectorAll('[aria-invalid]').forEach(clearError);
    dialog.returnValue = '';
    dialog.showModal();
    const body = dialog.querySelector('.dialog-body');
    if (body) body.scrollTop = 0;
    dialog.addEventListener('close', () => {
      if (dialog.open) return;
      form?.reset();
      if (!page || document.querySelector('dialog[open]')) return;
      root.classList.remove('dialog-open');
      root.style.removeProperty('--scroll-gap');
      const target = opener?.isConnected ? opener : document.querySelector('[data-focus-key="' + opener?.dataset.focusKey + '"]');
      if (target && !target.hidden && target !== document.body) target.focus({ preventScroll: true });
      else document.querySelector('.tab.active').focus({ preventScroll: true });
      window.scrollTo(page.x, page.y);
      page = null;
    }, { once: true });
  }

  // A save replaces the list, including the button that originally opened the dialog.
  function rememberListFocus(list, fallback) {
    const active = document.activeElement;
    const key = list.contains(active) && active.dataset.focusKey;
    return () => {
      if (!key || document.querySelector('dialog[open]')) return;
      const replacement = list.querySelector('[data-focus-key="' + key + '"]');
      (replacement?.getClientRects().length ? replacement : fallback).focus({ preventScroll: true });
    };
  }

  function confirmDelete(title, description) {
    confirmation.querySelector('h2').textContent = '删除' + title + '？';
    document.querySelector('#confirm-description').textContent = description;
    open(confirmation);
    return new Promise(resolve => {
      confirmation.addEventListener('close', () => resolve(confirmation.returnValue === 'delete'), { once: true });
    });
  }
  document.querySelector('#confirm-accept').addEventListener('click', () => confirmation.close('delete'));
  document.querySelectorAll('[data-close]').forEach(button => {
    button.addEventListener('click', () => button.closest('dialog').close());
  });

  function clearError(input) {
    if (!input.hasAttribute('aria-invalid')) return;
    input.removeAttribute('aria-invalid');
    document.getElementById(input.getAttribute('aria-describedby'))?.remove();
    input.removeAttribute('aria-describedby');
  }

  function fieldError(input, message) {
    clearError(input);
    const error = document.createElement('small');
    error.className = 'field-error';
    error.id = input.form.id + '-' + input.name + '-error';
    error.textContent = message;
    input.setAttribute('aria-invalid', 'true');
    input.setAttribute('aria-describedby', error.id);
    input.closest('.field').append(error);
  }

  function reveal(input) {
    for (let node = input.parentElement; node; node = node.parentElement) {
      if (node.tagName === 'DETAILS') node.open = true;
    }
    input.focus({ preventScroll: true });
    input.closest('.field').scrollIntoView({ block: 'nearest' });
  }

  function validate(input) {
    if (!input.willValidate || input.closest('[hidden]')) return true;
    clearError(input);
    const v = input.validity;
    let message;
    if (v.badInput || v.stepMismatch) message = '请填写有效的整数';
    else if (input.required && !input.value.trim()) message = '请填写' + input.closest('.field').querySelector('span').textContent;
    else if (v.typeMismatch) message = '请填写包含协议的完整地址';
    else if (v.rangeUnderflow || v.rangeOverflow) message = input.max ? '请输入 ' + input.min + ' 至 ' + input.max + ' 之间的数值' : '请输入不小于 ' + input.min + ' 的数值';
    else if (v.patternMismatch) message = input.name === 'totp_code' ? '请填写 6 位数字' : '请填写数字';
    else if (!v.valid) message = input.validationMessage;
    if (!message) return true;
    fieldError(input, message);
    return false;
  }

  function busy(form, pending, activeButton = null) {
    const submitButtons = Array.from(form.querySelectorAll('button[type=submit], button[data-submit-mode]'));
    const primarySubmit = activeButton || form.querySelector('button[type=submit]');
    const ticket = {};
    if (pending) {
      for (const btn of submitButtons) {
        if (!btn.dataset.label) btn.dataset.label = btn.textContent;
      }
      submissions.set(form, ticket);
      form.querySelector('.error-message').textContent = '';
    } else submissions.delete(form);
    for (const btn of submitButtons) {
      btn.disabled = pending;
      if (!pending && btn.dataset.label) {
        btn.textContent = btn.dataset.label;
      }
    }
    if (pending && primarySubmit) {
      const mode = primarySubmit.dataset?.submitMode;
      primarySubmit.textContent = form.id === 'login-form'
        ? '登录中…'
        : mode === 'save_and_test'
          ? '保存并测试中…'
          : '保存中…';
    }
    form.setAttribute('aria-busy', String(pending));
    return () => submissions.get(form) === ticket;
  }

  function saveError(form, message) {
    const spaHint = '此处填写 localStorage/sessionStorage 键名，请勿粘贴明文令牌或 JSON';
    const fieldRules = [
      { match: 'timezone', name: 'timezone', hint: '请输入有效的 IANA 时区，例如 Asia/Shanghai' },
      { match: 'config.user_id', name: 'user_id', hint: '请填写有效的站点用户 ID（NewAPI 需为正整数）' },
      { match: 'config.checkin.page_path', name: 'checkin_page_path', hint: '请填写以 / 开头的站内路径或合法 SPA hash 路由（如 /#/dashboard）' },
      { match: 'config.checkin.api_path', name: 'checkin_api_path', hint: '请填写有效的站内 API 路径（不支持 # 片段）' },
      { match: 'config.verification.response_url', name: 'verification_response_url', hint: '请使用与站点同源的地址或站内路径' },
      { match: 'config.verification.response_success_key', name: 'verification_response_success_key', hint: '字段名不能包含空格，请检查长度' },
      { match: 'config.browser_spa.local_token_key', name: 'spa_local_token_key', hint: spaHint },
      { match: 'config.browser_spa.session_token_key', name: 'spa_session_token_key', hint: spaHint },
      { match: 'config.browser_spa.user_id_key', name: 'spa_user_id_key', hint: spaHint },
      { match: 'config.browser_spa.user_json_key', name: 'spa_user_json_key', hint: spaHint },
      { match: 'proxy_id', name: 'proxy_id', hint: '请选择有效的代理' },
    ];
    const rule = fieldRules.find(item => message.includes(item.match));
    const input = rule && form.elements.namedItem(rule.name);
    if (input && !input.closest('[hidden]')) {
      fieldError(input, rule.hint);
      reveal(input);
      return;
    }
    const error = form.querySelector('.error-message');
    error.textContent = '保存失败，' + message;
    error.tabIndex = -1;
    error.focus({ preventScroll: true });
  }

  for (const form of document.querySelectorAll('dialog form')) {
    form.noValidate = true;
    form.addEventListener('input', event => clearError(event.target));
    form.addEventListener('submit', event => {
      const errors = Array.from(form.elements).filter(input => !validate(input));
      if (errors.length || form.getAttribute('aria-busy') === 'true') {
        event.preventDefault();
        event.stopImmediatePropagation();
        if (errors.length) reveal(errors[0]);
      }
    });
  }
  return { open, confirmDelete, saveError, fieldError, clearError, reveal, validate, busy, rememberListFocus };
})();
