package browser

// maskOverlayScript 在通过 agent-browser 截图前，于本地遮罩所有表单输入值、
// contenteditable、TokenSelector、跨来源/不可访问/sandbox/srcdoc iframe 及已知敏感文本节点。
// 对严格同源且位于账号 AllowedOrigins 白名单内、非 sandbox/srcdoc、非认证/人机验证路径的可访问 iframe，
// 递归进入其 contentDocument 执行同等敏感遮罩；其余所有 iframe 均 fail-closed 整块涂黑。
// 绝不读取 input.value、Cookie 或 localStorage，也不注入任何可被滥用的全局引用。
const maskOverlayScript = `(secrets,tokenSelector,allowedOrigins) => {
 secrets=secrets||[];
 const allowed=(allowedOrigins||[]).map(v=>{try{return new URL(String(v||'')).origin.toLowerCase();}catch(_){return '';}}).filter(Boolean);
 const topOrigin=(location.origin||'').toLowerCase();
 const masks=[];
 const sensitive=e=>e.matches('input,textarea,[contenteditable]:not([contenteditable="false"]),[data-sensitive],[autocomplete="one-time-code"]')||/password|secret|token|otp|totp|api.?key/i.test((e.name||'')+' '+(e.id||''));
 const canEnterFrame=(frame,depth)=>{
  if(depth>=4)return null;
  try{
   if(frame.hasAttribute('sandbox')||frame.hasAttribute('srcdoc'))return null;
   const doc=frame.contentDocument;
   const win=frame.contentWindow;
   if(!doc||!win||!doc.documentElement||!doc.body||doc.readyState==='loading')return null;
   const proto=(win.location&&win.location.protocol||'').toLowerCase();
   if(proto!=='http:'&&proto!=='https:')return null;
   const origin=(win.location&&win.location.origin||'').toLowerCase();
   if(!origin||origin==='null'||origin!==topOrigin)return null;
   if(!allowed.includes(origin))return null;
   const path=((win.location.pathname||'')+(win.location.hash||'')).toLowerCase();
   if(/(?:turnstile|hcaptcha|recaptcha|geetest|captcha|oauth|login|auth|signin|sign-in|sso|2fa|mfa|totp|challenge)/i.test(path))return null;
   return doc;
  }catch(_){return null;}
 };
 const maskDoc=(doc,depth,ox,oy)=>{
  const win=doc.defaultView||window;
  const old=doc.getElementById('__ach_overlay'); if(old) old.remove();
  const layer=doc.createElement('div'); layer.id='__ach_overlay';
  layer.style.cssText='position:fixed;inset:0;pointer-events:none;z-index:2147483647';
  doc.documentElement.appendChild(layer);
  const visible=e=>{const r=e.getBoundingClientRect(),s=win.getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'&&r.bottom>0&&r.right>0&&r.top<win.innerHeight&&r.left<win.innerWidth};
  const cover=r=>{const d=doc.createElement('div'); d.style.cssText='position:fixed;background:#111!important;color:#111!important;pointer-events:none;';d.style.left=r.left+'px';d.style.top=r.top+'px';d.style.width=r.width+'px';d.style.height=r.height+'px';layer.appendChild(d);masks.push({x:ox+r.left,y:oy+r.top,width:r.width,height:r.height});};
  const roots=[doc];
  for(let ri=0;ri<roots.length;ri++) {
   for(const e of roots[ri].querySelectorAll('*')) {
    if(e===layer||layer.contains(e))continue;
    if(e.shadowRoot)roots.push(e.shadowRoot);
    if(!visible(e))continue;
    const r=e.getBoundingClientRect();
    if((e.tagName||'').toUpperCase()==='IFRAME'){
     if(sensitive(e)||(tokenSelector&&e.matches(tokenSelector))){cover(r);continue;}
     const childDoc=canEnterFrame(e,depth);
     if(childDoc){try{maskDoc(childDoc,depth+1,ox+r.left,oy+r.top);}catch(_){cover(r);}}else{cover(r);}
     continue;
    }
    if(sensitive(e)||(tokenSelector&&e.matches(tokenSelector)))cover(r);
    // 遮罩已知机密的文本节点；包括混合内联标签、Cookie 值及本地生成的 OTP（忽略过短值避免涂黑错误码）。
    for(const node of e.childNodes){if(node.nodeType===3&&secrets.some(v=>v&&v.length>=4&&node.textContent.includes(v))){const range=doc.createRange();range.selectNodeContents(node);for(const box of range.getClientRects())cover(box);}}
    if(e.children.length===0&&e.textContent&&secrets.some(v=>v&&v.length>=4&&e.textContent.includes(v)))cover(r);
   }
  }
 };
 maskDoc(document,0,0,0);
 return {masks,width:innerWidth,height:innerHeight};
}`

const clearOverlayScript = `() => {
 const clearDoc=(doc,depth)=>{
  if(!doc)return;
  const e=doc.getElementById('__ach_overlay'); if(e)e.remove();
  if(depth>=4)return;
  const roots=[doc];
  for(let ri=0;ri<roots.length;ri++){
   for(const n of roots[ri].querySelectorAll('*')){
    if(n.shadowRoot)roots.push(n.shadowRoot);
    if((n.tagName||'').toUpperCase()==='IFRAME'){try{if(n.contentDocument)clearDoc(n.contentDocument,depth+1);}catch(_){}}
   }
  }
 };
 clearDoc(document,0);
}`

// sameOriginFrameTextScript 仅用于本地确定性 DOM 证据复核（Tier 2），
// 严格限制在同源、非 sandbox/srcdoc、非认证/人机验证路径且位于 AllowedOrigins 白名单内的可见 iframe，
// 绝不读取 input.value、Cookie 或 localStorage，返回值绝不发给视觉模型或写入日志。
const sameOriginFrameTextScript = `(allowedOrigins) => {
 const allowed=(allowedOrigins||[]).map(v=>{try{return new URL(String(v||'')).origin.toLowerCase();}catch(_){return '';}}).filter(Boolean);
 const topOrigin=(location.origin||'').toLowerCase();
 const parts=[];
 let total=0;
 const maxChars=16384;
 const walk=(doc,depth)=>{
  if(!doc||depth>=4||total>=maxChars)return;
  const win=doc.defaultView||window;
  const visible=e=>{const r=e.getBoundingClientRect(),s=win.getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'};
  const roots=[doc];
  for(let ri=0;ri<roots.length;ri++){
   for(const e of roots[ri].querySelectorAll('*')){
    if(e.shadowRoot)roots.push(e.shadowRoot);
    if((e.tagName||'').toUpperCase()!=='IFRAME'||!visible(e))continue;
    try{
     if(e.hasAttribute('sandbox')||e.hasAttribute('srcdoc'))continue;
     const childDoc=e.contentDocument;
     const childWin=e.contentWindow;
     if(!childDoc||!childWin||!childDoc.documentElement||!childDoc.body||childDoc.readyState==='loading')continue;
     const proto=(childWin.location&&childWin.location.protocol||'').toLowerCase();
     if(proto!=='http:'&&proto!=='https:')continue;
     const origin=(childWin.location&&childWin.location.origin||'').toLowerCase();
     if(!origin||origin==='null'||origin!==topOrigin)continue;
     if(!allowed.includes(origin))continue;
     const path=((childWin.location.pathname||'')+(childWin.location.hash||'')).toLowerCase();
     if(/(?:turnstile|hcaptcha|recaptcha|geetest|captcha|oauth|login|auth|signin|sign-in|sso|2fa|mfa|totp|challenge)/i.test(path))continue;
     const text=(childDoc.body.innerText||'').trim();
     if(text){
      const remain=maxChars-total;
      if(remain>0){
       const chunk=text.slice(0,remain);
       parts.push(chunk);
       total+=chunk.length;
      }
     }
     walk(childDoc,depth+1);
    }catch(_){}
   }
  }
 };
 walk(document,0);
 return parts.join('\n');
}`

// sameOriginFrameSelectorVisibleScript 仅在顶层未命中显式配置的 Success/Already 选择器时，
// 在严格同源、非 sandbox/srcdoc、非认证/人机验证路径且位于 AllowedOrigins 白名单内的可见 iframe 中检查该选择器是否可见。
const sameOriginFrameSelectorVisibleScript = `(selector,allowedOrigins) => {
 if(!selector)return false;
 const allowed=(allowedOrigins||[]).map(v=>{try{return new URL(String(v||'')).origin.toLowerCase();}catch(_){return '';}}).filter(Boolean);
 const topOrigin=(location.origin||'').toLowerCase();
 const walk=(doc,depth)=>{
  if(!doc||depth>=4)return false;
  const win=doc.defaultView||window;
  const visible=e=>{const r=e.getBoundingClientRect(),s=win.getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'};
  const roots=[doc];
  for(let ri=0;ri<roots.length;ri++){
   for(const e of roots[ri].querySelectorAll('*')){
    if(e.shadowRoot)roots.push(e.shadowRoot);
    if((e.tagName||'').toUpperCase()!=='IFRAME'||!visible(e))continue;
    try{
     if(e.hasAttribute('sandbox')||e.hasAttribute('srcdoc'))continue;
     const childDoc=e.contentDocument;
     const childWin=e.contentWindow;
     if(!childDoc||!childWin||!childDoc.documentElement||!childDoc.body||childDoc.readyState==='loading')continue;
     const proto=(childWin.location&&childWin.location.protocol||'').toLowerCase();
     if(proto!=='http:'&&proto!=='https:')continue;
     const origin=(childWin.location&&childWin.location.origin||'').toLowerCase();
     if(!origin||origin==='null'||origin!==topOrigin)continue;
     if(!allowed.includes(origin))continue;
     const path=((childWin.location.pathname||'')+(childWin.location.hash||'')).toLowerCase();
     if(/(?:turnstile|hcaptcha|recaptcha|geetest|captcha|oauth|login|auth|signin|sign-in|sso|2fa|mfa|totp|challenge)/i.test(path))continue;
     const cWin=childDoc.defaultView||childWin;
     const cVisible=el=>{const r=el.getBoundingClientRect(),s=cWin.getComputedStyle(el);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'};
     const cRoots=[childDoc];
     for(let ci=0;ci<cRoots.length;ci++){
      for(const n of cRoots[ci].querySelectorAll('*')){if(n.shadowRoot)cRoots.push(n.shadowRoot);}
      for(const hit of cRoots[ci].querySelectorAll(selector)){if(cVisible(hit))return true;}
     }
     if(walk(childDoc,depth+1))return true;
    }catch(_){}
   }
  }
  return false;
 };
 return walk(document,0);
}`

// inspectScript 的返回值只在本地判断；token/code 不允许进入视觉提示。
const inspectScript = `(goal) => {
 const roots=[document];for(let i=0;i<roots.length;i++){for(const e of roots[i].querySelectorAll('*')){if(e.shadowRoot)roots.push(e.shadowRoot);}}
 const all=s=>roots.flatMap(r=>Array.from(r.querySelectorAll(s)));
 const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden'};
 const has=s=>s&&all(s).some(visible);
 // 标准 Turnstile 的响应框是 type=hidden 的零尺寸 input，按可见性判断会漏掉；
 // 响应框尚未写入一次性 Token（或可见组件尚未渲染出响应框）即视为待完成。
 // 已写入 Token 说明站点侧挑战已通过，此时残留的 iframe 不再视为待处理挑战。
 const turnstileInputs=all('input[name="cf-turnstile-response"]');
 const turnstileWidget=has('[id^="cf-chl"],.cf-turnstile,iframe[src*="challenges.cloudflare.com"]');
 const turnstilePending=turnstileInputs.some(e=>((e.value||'').trim()).length===0)||(turnstileInputs.length===0&&turnstileWidget);
 const otherChallenge=has('[data-ach-challenge],#challenge-running,#challenge-stage,iframe[src*="hcaptcha.com"],iframe[src*="recaptcha"],.h-captcha,.g-recaptcha,.geetest_widget,#nc_1_wrapper,.aliyun-captcha,#aliyunCaptcha-window-popup,.nc-container,#captcha-element,#capture-container,#_umfp')||!!document.querySelector('meta[name^="aliyun_waf"]');
 // 提交控件被站点锁定（disabled）时本地登录必然无效，由调用方决定是否等待。
 const submits=all('button[type="submit"],input[type="submit"]');
 const submitLocked=submits.length>0&&submits.every(e=>e.disabled||e.getAttribute('aria-disabled')==='true');
 const login=has('input[type="password"]');
 const otp=has('input[autocomplete="one-time-code"],input[name="otp"],input[name="totp"]');
 let token='';if(goal.TokenSelector){const e=all(goal.TokenSelector)[0];if(e)token=e.value||e.textContent||'';}
 const bodyText=((document.body&&document.body.innerText)||'').trim().slice(0,1500);
 const lowerBody=bodyText.toLowerCase();
 const verifying=/正在验证|verifying|checking your browser/.test(lowerBody)||all('[aria-busy="true"],.ctp-spinner,.challenge-spinner').some(visible);
 const failed=/验证失败|verification failed|challenge failed/.test(lowerBody);
 const challenge=goal.ChallengeSelector?has(goal.ChallengeSelector):(otherChallenge||turnstilePending||verifying||failed);
 const challengePhase=verifying?'verifying':failed?'failed':(challenge?'ready':'');
 return {URL:location.href,Ready:document.readyState!=='loading',Challenge:!!challenge,ChallengePhase:challengePhase,LoginRequired:!!login,TOTPRequired:!!otp,SubmitLocked:!!submitLocked,Completed:!!has(goal.SuccessSelector),Token:token,Title:document.title||'',BodySnippet:bodyText};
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
 // 提交按钮仍被挑战锁定（disabled）时不得点击：此时提交必然失败，只会白白消耗登录次数。
 if(changed){const submit=query(login.SubmitSelector||'button[type="submit"],input[type="submit"]');if(submit&&!submit.disabled&&submit.getAttribute('aria-disabled')!=='true')submit.click();}
 return changed;
}`
