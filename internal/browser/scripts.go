package browser

// maskOverlayScript 在通过 agent-browser 截图前，于本地遮罩所有表单输入值、
// contenteditable、TokenSelector、跨来源 iframe 及已知敏感文本节点。
// 绝不读取 input.value、Cookie 或 localStorage，也不注入任何可被滥用的全局引用。
const maskOverlayScript = `(secrets,tokenSelector) => {
 secrets=secrets||[];
 const old=document.getElementById('__ach_overlay'); if(old) old.remove();
 const layer=document.createElement('div'); layer.id='__ach_overlay';
 layer.style.cssText='position:fixed;inset:0;pointer-events:none;z-index:2147483647';
 document.documentElement.appendChild(layer);
 const masks=[];
 const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'&&r.bottom>0&&r.right>0&&r.top<innerHeight&&r.left<innerWidth};
 const cover=r=>{const d=document.createElement('div'); d.style.cssText='position:fixed;background:#111!important;color:#111!important;pointer-events:none;';d.style.left=r.left+'px';d.style.top=r.top+'px';d.style.width=r.width+'px';d.style.height=r.height+'px';layer.appendChild(d);masks.push({x:r.left,y:r.top,width:r.width,height:r.height});};
 const sensitive=e=>e.matches('input,textarea,[contenteditable="true"],[data-sensitive],[autocomplete="one-time-code"]')||/password|secret|token|otp|totp|api.?key/i.test((e.name||'')+' '+(e.id||''));
 const roots=[document];
 for(let ri=0;ri<roots.length;ri++) {
  for(const e of roots[ri].querySelectorAll('*')) {
   if(e===layer||layer.contains(e))continue;
   if(e.shadowRoot)roots.push(e.shadowRoot);
   if(!visible(e))continue;
   const r=e.getBoundingClientRect();
   if(sensitive(e)||e.tagName==='IFRAME'||(tokenSelector&&e.matches(tokenSelector)))cover(r);
   // 遮罩已知机密的文本节点；包括混合内联标签、Cookie 值及本地生成的 OTP（忽略过短值避免涂黑错误码）。
   for(const node of e.childNodes){if(node.nodeType===3&&secrets.some(v=>v&&v.length>=4&&node.textContent.includes(v))){const range=document.createRange();range.selectNodeContents(node);for(const box of range.getClientRects())cover(box);}}
   if(e.children.length===0&&e.textContent&&secrets.some(v=>v&&v.length>=4&&e.textContent.includes(v)))cover(r);
  }
 }
 return {masks,width:innerWidth,height:innerHeight};
}`

const clearOverlayScript = `() => { const e=document.getElementById('__ach_overlay'); if(e)e.remove(); }`

// inspectScript 的返回值只在本地判断；token/code 不允许进入视觉提示。
const inspectScript = `(goal) => {
 const roots=[document];for(let i=0;i<roots.length;i++){for(const e of roots[i].querySelectorAll('*')){if(e.shadowRoot)roots.push(e.shadowRoot);}}
 const all=s=>roots.flatMap(r=>Array.from(r.querySelectorAll(s)));
 const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden'};
 const has=s=>s&&all(s).some(visible);
 const challenge=has(goal.ChallengeSelector||'[data-ach-challenge],#challenge-running,#challenge-stage,[id^="cf-chl"],.cf-turnstile,iframe[src*="challenges.cloudflare.com"],iframe[src*="hcaptcha.com"],iframe[src*="recaptcha"],.h-captcha,.g-recaptcha,.geetest_widget,#nc_1_wrapper,.aliyun-captcha,#aliyunCaptcha-window-popup');
 const login=has('input[type="password"]');
 const otp=has('input[autocomplete="one-time-code"],input[name="otp"],input[name="totp"]');
 let token='';if(goal.TokenSelector){const e=all(goal.TokenSelector)[0];if(e)token=e.value||e.textContent||'';}
 const bodyText=((document.body&&document.body.innerText)||'').trim().slice(0,1500);
 return {URL:location.href,Ready:document.readyState!=='loading',Challenge:!!challenge,LoginRequired:!!login,TOTPRequired:!!otp,Completed:!!has(goal.SuccessSelector),Token:token,Title:document.title||'',BodySnippet:bodyText};
}`

const fillScript = `(login) => {
 if(location.origin.toLowerCase()!==login.Origin.toLowerCase())return false;
 const roots=[document];for(let i=0;i<roots.length;i++){for(const e of roots[i].querySelectorAll('*'))if(e.shadowRoot)roots.push(e.shadowRoot);}
 const query=s=>{for(const r of roots){const e=r.querySelector(s);if(e)return e;}return null;};
 const put=(selector,value)=>{if(!value)return false;const e=query(selector);if(!e)return false;if(e.form&&new URL(e.form.action||location.href,location.href).origin.toLowerCase()!==login.Origin.toLowerCase())throw new Error('cross-origin form blocked');const r=e.getBoundingClientRect();if(!r.width||!r.height)return false;const proto=e instanceof HTMLTextAreaElement?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;Object.getOwnPropertyDescriptor(proto,'value').set.call(e,value);e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));return true;};
 let changed=false;
 changed=put(login.UsernameSelector||'input[autocomplete="username"],input[name="login"],input[name="username"],input[type="email"]',login.Username)||changed;
 changed=put(login.PasswordSelector||'input[type="password"]',login.Password)||changed;
 changed=put(login.OTPSelector||'input[autocomplete="one-time-code"],input[name="otp"],input[name="totp"]',login.OTP)||changed;
 if(changed){const submit=query(login.SubmitSelector||'button[type="submit"],input[type="submit"]');if(submit)submit.click();}
 return changed;
}`
