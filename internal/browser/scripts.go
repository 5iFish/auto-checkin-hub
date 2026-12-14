package browser

// snapshotScript 同时枚举开放的 Shadow DOM、构建 SoM、遮罩所有表单值。
// 跨来源 iframe 无法读取，截图中默认遮罩其内部，仅保留可点击的外框标号。
// 未向模型传递 input.value、链接 URL、页面正文、Cookie 或 localStorage。
const snapshotScript = `(secrets,tokenSelector) => {
 secrets=secrets||[];
 const old=document.getElementById('__ach_overlay'); if(old) old.remove();
 const layer=document.createElement('div'); layer.id='__ach_overlay';
 layer.style.cssText='position:fixed;inset:0;pointer-events:none;z-index:2147483647';
 document.documentElement.appendChild(layer);
 const marks=[], masks=[], refs=[];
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
   if(marks.length>=300||!e.matches('button,a,[role="button"],[role="checkbox"],[role="slider"],input:not([type="hidden"]),select,textarea,iframe,[tabindex]'))continue;
   const id=marks.length+1;
   // 仅允许有限的操作性标签；不泄露可能包含凭据的页面文字。
   let text='';
   if(!sensitive(e)) {
    const raw=(e.innerText||e.getAttribute('aria-label')||'').trim().toLowerCase();
    const safe=['sign in','log in','login','submit','continue','authorize','approve','confirm','check in','check-in','verify','next','登录','确认','授权','签到','继续','验证'];
    text=safe.find(v=>raw===v)||'';
   }
   marks.push({id,x:Math.max(0,Math.round(r.left)),y:Math.max(0,Math.round(r.top)),width:Math.round(Math.min(r.right,innerWidth)-Math.max(0,r.left)),height:Math.round(Math.min(r.bottom,innerHeight)-Math.max(0,r.top)),tag:e.tagName.toLowerCase(),text});refs.push(e);
  }
 }
 // 同来源 iframe 的字段也不会出现在截图中：iframe 已整体遮罩。
 for(const m of marks){const d=document.createElement('span');d.textContent=String(m.id);d.style.cssText='position:fixed;background:#ffef00;color:#000;border:2px solid #000;font:bold 14px sans-serif;padding:1px 3px;';d.style.left=m.x+'px';d.style.top=m.y+'px';layer.appendChild(d);}
 window.__ach_mark_refs=refs;
 return {marks,masks,width:innerWidth,height:innerHeight};
}`

const clearOverlayScript = `() => { const e=document.getElementById('__ach_overlay'); if(e)e.remove(); }`

// 点击前重新确认元素仍连接到文档，并读取其当前中心，避免使用过时坐标。
const markPointScript = `(id) => {
 const e=(window.__ach_mark_refs||[])[id-1];
 if(!e||!e.isConnected)throw new Error('stale mark');
 const r=e.getBoundingClientRect(),s=getComputedStyle(e);
 if(!r.width||!r.height||s.visibility==='hidden'||s.display==='none')throw new Error('hidden mark');
 const x=(Math.max(0,r.left)+Math.min(innerWidth,r.right))/2,y=(Math.max(0,r.top)+Math.min(innerHeight,r.bottom))/2;
 if(x<0||y<0||x>=innerWidth||y>=innerHeight)throw new Error('offscreen mark');
 return {X:x,Y:y};
}`

// inspectScript 的返回值只在本地判断；token/code 不允许进入视觉提示。
const inspectScript = `(goal) => {
 const roots=[document];for(let i=0;i<roots.length;i++){for(const e of roots[i].querySelectorAll('*')){if(e.shadowRoot)roots.push(e.shadowRoot);}}
 const all=s=>roots.flatMap(r=>Array.from(r.querySelectorAll(s)));
 const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden'};
 const has=s=>s&&all(s).some(visible);
 const challenge=has(goal.ChallengeSelector||'[data-ach-challenge],#challenge-running,#challenge-stage,[id^="cf-chl"],.cf-turnstile,iframe[src*="challenges.cloudflare.com"]');
 const login=has('input[type="password"]');
 const otp=has('input[autocomplete="one-time-code"],input[name="otp"],input[name="totp"]');
 let token='';if(goal.TokenSelector){const e=all(goal.TokenSelector)[0];if(e)token=e.value||e.textContent||'';}
 return {URL:location.href,Ready:document.readyState!=='loading',Challenge:!!challenge,LoginRequired:!!login,TOTPRequired:!!otp,Completed:!!has(goal.SuccessSelector),Token:token};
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

const typeScript = `(text,markID) => {
 let e=markID>0?(window.__ach_mark_refs||[])[markID-1]:document.activeElement;
 while(e&&e.shadowRoot&&e.shadowRoot.activeElement)e=e.shadowRoot.activeElement;
 if(!e||!e.isConnected||!e.matches('input,textarea,[contenteditable="true"]'))return false;
 if(e.matches('input[type="password"],[autocomplete="one-time-code"]')||/password|secret|token|otp|totp|api.?key|username|email|login/i.test((e.name||'')+' '+(e.id||'')+' '+(e.autocomplete||'')))return false;
 e.focus();return true;
}`
