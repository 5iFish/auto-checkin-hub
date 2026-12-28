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
 const nonSecretInput=e=>(e.tagName||'').toUpperCase()==='INPUT'&&/^(?:checkbox|radio|button|submit|reset)$/i.test(e.type||'');
 const sensitive=e=>(!nonSecretInput(e)&&e.matches('input,textarea,[contenteditable]:not([contenteditable="false"]),[data-sensitive],[autocomplete="one-time-code"]'))||e.matches('[data-sensitive],[autocomplete="one-time-code"]')||/password|secret|token|otp|totp|api.?key/i.test((e.name||'')+' '+(e.id||''));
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

// sameOriginIframesLoadingScript 检查顶层页面中是否存在仍处于加载中的合法同源内容 iframe，
// 让 Snapshot / CaptureDOMState 在遮罩与文本采集前短暂等待其就绪，避免首帧整块涂黑或漏读。
const sameOriginIframesLoadingScript = `(allowedOrigins) => {
 const allowed=(allowedOrigins||[]).map(v=>{try{return new URL(String(v||'')).origin.toLowerCase();}catch(_){return '';}}).filter(Boolean);
 const topOrigin=(location.origin||'').toLowerCase();
 const authRe=/(?:turnstile|hcaptcha|recaptcha|geetest|captcha|oauth|login|auth|signin|sign-in|sso|2fa|mfa|totp|challenge)/i;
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
     const rawSrc=(e.getAttribute('src')||'').trim();
     if(rawSrc){
      const parsed=new URL(rawSrc,win.location.href);
      const proto=(parsed.protocol||'').toLowerCase();
      const srcOrigin=(parsed.origin||'').toLowerCase();
      const srcPath=((parsed.pathname||'')+(parsed.hash||'')).toLowerCase();
      if((proto!=='http:'&&proto!=='https:')||!srcOrigin||srcOrigin==='null'||srcOrigin!==topOrigin||!allowed.includes(srcOrigin)||authRe.test(srcPath))continue;
     }
     const childDoc=e.contentDocument;
     const childWin=e.contentWindow;
     if(!childDoc||!childWin||!childDoc.documentElement||!childDoc.body||childDoc.readyState==='loading')return true;
     const proto=(childWin.location&&childWin.location.protocol||'').toLowerCase();
     if(rawSrc&&proto==='about:')return true;
     if(proto!=='http:'&&proto!=='https:')continue;
     const origin=(childWin.location&&childWin.location.origin||'').toLowerCase();
     if(!origin||origin==='null'||origin!==topOrigin)continue;
     if(!allowed.includes(origin))continue;
     const path=((childWin.location.pathname||'')+(childWin.location.hash||'')).toLowerCase();
     if(authRe.test(path))continue;
     if(walk(childDoc,depth+1))return true;
    }catch(_){}
   }
  }
  return false;
 };
 return walk(document,0);
}`

// sameOriginFrameButtonsScript 仅用于本地确定性 DOM 证据复核（Tier 2），
// 收集顶层 shadow DOM 及严格同源白名单内非认证 iframe 中可见按钮的文本与 disabled 状态，
// 绝不读取 input.value、Cookie 或 localStorage，返回值绝不发给视觉模型或写入日志。
const sameOriginFrameButtonsScript = `(allowedOrigins) => {
 const allowed=(allowedOrigins||[]).map(v=>{try{return new URL(String(v||'')).origin.toLowerCase();}catch(_){return '';}}).filter(Boolean);
 const topOrigin=(location.origin||'').toLowerCase();
 const out=[];
 const maxButtons=64;
 const walk=(doc,depth)=>{
  if(!doc||depth>=4||out.length>=maxButtons)return;
  const win=doc.defaultView||window;
  const visible=e=>{const r=e.getBoundingClientRect(),s=win.getComputedStyle(e);return r.width>0&&r.height>0&&s.visibility!=='hidden'&&s.display!=='none'};
  const roots=[doc];
  for(let ri=0;ri<roots.length;ri++){
   for(const e of roots[ri].querySelectorAll('*')){
    if(out.length>=maxButtons)return;
    if(e.shadowRoot)roots.push(e.shadowRoot);
    const tag=(e.tagName||'').toUpperCase();
    if(tag==='IFRAME'){
     if(!visible(e))continue;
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
      walk(childDoc,depth+1);
     }catch(_){}
     continue;
    }
    const role=(e.getAttribute&&e.getAttribute('role')||'').toLowerCase();
    if((tag==='BUTTON'||role==='button')&&visible(e)){
     const label=((e.innerText||e.textContent||e.getAttribute('aria-label')||'')+'').replace(/\s+/g,' ').trim().slice(0,120);
     if(label){
      const disabled=!!(e.disabled||e.getAttribute('aria-disabled')==='true'||e.hasAttribute('disabled'));
      out.push({role:'button',name:label,disabled});
     }
    }
   }
  }
 };
 walk(document,0);
 return out;
}`

// scrollContainerScript 在主文档、open shadow DOM 及严格同源白名单非认证 iframe 中寻找
// 最大面积且沿目标方向仍有滚动余量的可见滚动容器并执行滚动，返回真实位移与中心坐标。
// 绝不读取 input.value、Cookie 或 localStorage。
const scrollContainerScript = `(dir,pixels,allowedOrigins) => {
 const allowed=(allowedOrigins||[]).map(v=>{try{return new URL(String(v||'')).origin.toLowerCase();}catch(_){return '';}}).filter(Boolean);
 const topOrigin=(location.origin||'').toLowerCase();
 const dx=dir==='left'?-pixels:dir==='right'?pixels:0;
 const dy=dir==='up'?-pixels:dir==='down'?pixels:0;
 const vertical=dir==='up'||dir==='down';
 let best=null;
 let fallbackTarget=null;
 const canScrollDir=(el)=>{
  if(!el)return false;
  if(dir==='down')return el.scrollTop+el.clientHeight<el.scrollHeight-1;
  if(dir==='up')return el.scrollTop>1;
  if(dir==='right')return el.scrollLeft+el.clientWidth<el.scrollWidth-1;
  if(dir==='left')return el.scrollLeft>1;
  return false;
 };
 const consider=(el,rect,area,isDocScroll)=>{
  if(area<=0)return;
  const cx=rect.left+rect.width/2;
  const cy=rect.top+rect.height/2;
  const scrollable=vertical?(el.scrollHeight>el.clientHeight+2):(el.scrollWidth>el.clientWidth+2);
  if(!scrollable)return;
  if(!fallbackTarget||area>fallbackTarget.area){fallbackTarget={area,x:cx,y:cy};}
  if(!canScrollDir(el))return;
  if(!best||area>best.area||(area===best.area&&!isDocScroll&&best.isDocScroll)){
   best={el,area,x:cx,y:cy,isDocScroll};
  }
 };
 const walk=(doc,depth,ox,oy)=>{
  if(!doc||depth>=4)return;
  const win=doc.defaultView||window;
  const vw=win.innerWidth||0,vh=win.innerHeight||0;
  const docEl=doc.scrollingElement||doc.documentElement||doc.body;
  if(docEl&&vw>0&&vh>0){
   consider(docEl,{left:ox,top:oy,width:vw,height:vh},vw*vh,true);
  }
  const visibleRect=e=>{
   const r=e.getBoundingClientRect(),s=win.getComputedStyle(e);
   if(r.width<=0||r.height<=0||s.visibility==='hidden'||s.display==='none')return null;
   const l=Math.max(0,r.left),t=Math.max(0,r.top),ri=Math.min(vw,r.right),bo=Math.min(vh,r.bottom);
   if(ri<=l||bo<=t)return null;
   return {left:ox+l,top:oy+t,width:ri-l,height:bo-t,style:s};
  };
  const roots=[doc];
  for(let ri=0;ri<roots.length;ri++){
   for(const e of roots[ri].querySelectorAll('*')){
    if(e.shadowRoot)roots.push(e.shadowRoot);
    const vr=visibleRect(e);
    if(!vr)continue;
    if((e.tagName||'').toUpperCase()==='IFRAME'){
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
      const fr=e.getBoundingClientRect();
      walk(childDoc,depth+1,ox+fr.left,oy+fr.top);
     }catch(_){}
     continue;
    }
    const ov=vertical?(vr.style.overflowY||vr.style.overflow||''):(vr.style.overflowX||vr.style.overflow||'');
    if(/(?:auto|scroll|overlay)/i.test(ov)){
     consider(e,vr,vr.width*vr.height,false);
    }
   }
  }
 };
 walk(document,0,0,0);
 if(!best){
  return {
   moved:false,
   deltaX:0,
   deltaY:0,
   targetX:fallbackTarget?Math.round(fallbackTarget.x):Math.round((window.innerWidth||1280)/2),
   targetY:fallbackTarget?Math.round(fallbackTarget.y):Math.round((window.innerHeight||900)/2)
  };
 }
 const beforeX=best.el.scrollLeft,beforeY=best.el.scrollTop;
 try{best.el.scrollBy({left:dx,top:dy,behavior:'instant'});}catch(_){best.el.scrollLeft=beforeX+dx;best.el.scrollTop=beforeY+dy;}
 const actualX=Math.round(best.el.scrollLeft-beforeX);
 const actualY=Math.round(best.el.scrollTop-beforeY);
 return {
  moved:Math.abs(actualX)>=1||Math.abs(actualY)>=1,
  deltaX:actualX,
  deltaY:actualY,
  targetX:Math.round(best.x),
  targetY:Math.round(best.y)
 };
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
 const otpSelector='input[autocomplete="one-time-code"],input[name="otp"],input[name="totp"],input[name="app_otp"],input#app_totp,input[name="sms_otp"],input#sms_totp,input[name="otp_code"],input[name="totp_code"],input[name="verification_code"],input[name="two_factor_code"],input[name="2fa_code"],input[name="mfa_code"]';
 const otpAttrRe=/(?:^|[-_])(?:totp|otp|2fa|mfa|two.?factor)(?:$|[-_]|code|token|input|field)|(?:^|[-_])verification.?code(?:$|[-_])/i;
 const nonOTPInputTypeRe=/^(?:hidden|checkbox|radio|button|submit|reset|file|image|range|color|email|search|url)$/i;
 const isOTPInput=e=>{
  if(!e||(e.tagName||'').toUpperCase()!=='INPUT')return false;
  if(nonOTPInputTypeRe.test(e.type||''))return false;
  if(!visible(e))return false;
  if(e.matches(otpSelector))return true;
  const key=((e.name||'')+' '+(e.id||'')).trim();
  return key!==''&&otpAttrRe.test(key);
 };
 const inputs=all('input');
 const otpInputs=inputs.filter(isOTPInput);
 const otpSet=new Set(otpInputs);
 const login=inputs.some(e=>(e.type||'').toLowerCase()==='password'&&visible(e)&&!otpSet.has(e));
 const path=(location.pathname||'').toLowerCase();
 const twoFactorRoute=!/\/settings(?:\/|$)/.test(path)&&/(?:^|\/)(?:sessions\/two-factor(?:\/|$)|two-factor(?:\/|$)|sessions\/verified-device(?:\/|$)|2fa(?:\/|$)|mfa(?:\/|$)|totp(?:\/|$))/.test(path);
 const otp=otpInputs.length>0||(!login&&twoFactorRoute);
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
 const visible=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>0&&r.height>0&&s.display!=='none'&&s.visibility!=='hidden'};
 const queryVisible=(s,scope)=>{
  const list=scope?[scope]:roots;
  for(const r of list){for(const e of r.querySelectorAll(s)){if(visible(e))return e;}}
  return null;
 };
 const query=(s,scope)=>{
  const hit=queryVisible(s,scope);
  if(hit)return hit;
  const list=scope?[scope]:roots;
  for(const r of list){const e=r.querySelector(s);if(e)return e;}
  return null;
 };
 const otpSelector='input[autocomplete="one-time-code"],input[name="otp"],input[name="totp"],input[name="app_otp"],input#app_totp,input[name="sms_otp"],input#sms_totp,input[name="otp_code"],input[name="totp_code"],input[name="verification_code"],input[name="two_factor_code"],input[name="2fa_code"],input[name="mfa_code"]';
 const otpAttrRe=/(?:^|[-_])(?:totp|otp|2fa|mfa|two.?factor)(?:$|[-_]|code|token|input|field)|(?:^|[-_])verification.?code(?:$|[-_])/i;
 const nonOTPInputTypeRe=/^(?:hidden|checkbox|radio|button|submit|reset|file|image|range|color|email|search|url)$/i;
 const findOTP=()=>{
  if(login.OTPSelector)return queryVisible(login.OTPSelector);
  const direct=queryVisible(otpSelector);
  if(direct)return direct;
  for(const r of roots){
   for(const e of r.querySelectorAll('input')){
    if(nonOTPInputTypeRe.test(e.type||'')||!visible(e))continue;
    const key=((e.name||'')+' '+(e.id||'')).trim();
    if(key!==''&&otpAttrRe.test(key))return e;
   }
  }
  return null;
 };
 let filledForm=null;
 const applyValue=(e,value)=>{
  if(!e||!value)return false;
  if(e.form&&new URL(e.form.action||location.href,location.href).origin.toLowerCase()!==login.Origin.toLowerCase())throw new Error('cross-origin form blocked');
  const r=e.getBoundingClientRect();if(!r.width||!r.height)return false;
  const proto=e instanceof HTMLTextAreaElement?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto,'value').set.call(e,value);
  e.dispatchEvent(new Event('input',{bubbles:true}));
  e.dispatchEvent(new Event('change',{bubbles:true}));
  if(e.form)filledForm=e.form;
  return true;
 };
 const put=(selector,value)=>{if(!value)return false;return applyValue(queryVisible(selector),value);};
 let changed=false;
 changed=put(login.UsernameSelector||'input[autocomplete="username"],input[name="login"],input[name="username"],input[type="email"]',login.Username)||changed;
 changed=put(login.PasswordSelector||'input[type="password"]',login.Password)||changed;
 if(login.OTP){changed=applyValue(findOTP(),login.OTP)||changed;}
 // 提交按钮仍被挑战锁定（disabled）时不得点击：此时提交必然失败，只会白白消耗登录次数。
 if(changed){
  const submitSelector=login.SubmitSelector||'button[type="submit"],input[type="submit"]';
  const submit=(filledForm&&query(submitSelector,filledForm))||query(submitSelector);
  if(submit&&!submit.disabled&&submit.getAttribute('aria-disabled')!=='true')submit.click();
 }
 return changed;
}`
