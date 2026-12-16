# Phase 4：授权站点浏览器与视觉交互核心

本模块只用于用户自有账号及明确授权自动化的站点。没有任何针对真实第三方服务的测试、密钥或硬编码登录流程，也不保证任意验证码可自动完成。所有网络测试使用本地 `httptest`；真实浏览器测试只访问本地页面。

## 模块与现有接口

- `totp.GenerateAt` / `totp.Generator`：RFC 6238、SHA1/SHA256、6/8 位、默认 30 秒、宽松 Base32、可注入时钟。
- `storage.LLMProvider`：已有 `llm_providers` 表。优先级和开关放在 `config_json`，API Key 由现有 Vault 加密并用行 ID 绑定 AAD。查询默认返回掩码；内部主备列表显式解密。
- `storage.Proxy`：已有 `proxies` 表。URL 中的用户名/密码被移入加密 `auth_ciphertext`。账号绑定、优先级、启用状态、健康状态同样存于此加密封装，无 schema 变更。三次连续连接失败标记不健康；成功重置。
- `storage.ChallengeTrace`：已有 `challenge_traces` 表。截图经脱敏后以压缩 PNG 保存，并在落库时再次加密；默认不保存截图。solver 每次运行清理超过 7 天的记录；无任务运行时可由调度器主动调用 `CleanupChallengeTraces`。
- `llm.Client`：OpenAI-compatible `/v1/chat/completions`，支持 PNG/JPEG data URL、Markdown fence 和文本 block 响应。主模型超时、HTTP 错误、JSON/动作/SoM 校验失败时切备用。禁止 HTTP 重定向携带图片离开配置端点。
- `browser.Manager` / `browser.Session`：本地 Rod 浏览器与可 Mock 接口。按身份哈希持久化到 `data_dir/profiles/<hash>`；系统 Chrome/Chromium/Edge、`ACH_BROWSER_BIN`、`ACH_BROWSER_CDP_URL`（WS 或 HTTP 发现）均支持。不会自动下载浏览器。
- `solver.Solver`：实现现有 `Solve(context.Context, provider.ChallengeRequest) (provider.ChallengeSolution, error)`，不是不存在的 `ChallengeResult` 类型。

## Phase 5 接线约定

`New(Options{Browser, Vision, Store, Resolve, Persist, ...})` 返回 solver。`VisionFromStore` 从现有存储构造主备模型网关，模型配置键为 `base_url`、`model`；不绑定厂商 SDK。

`Resolve` 是可信本地配置入口，返回 `Access`：

- `AccountID`、`ProfileKey`、精确 `AllowedOrigins`；
- 带 domain/path 的初始 `Cookies`；
- 本地 `Logins`（来源、选择器、用户名、密码、TOTP 密钥）；
- `Goal`（目标类别与成功条件）。

不能直接把页面或模型输出转成 `Access`。默认 Resolver 仅允许请求的精确来源并使用匿名 Profile；当前 provider 请求缺少账号 ID，**Phase 5 必须注入账号感知 Resolver** 才能提供账号隔离和自动登录。请求中的任意 `PageText`、`Metadata`、`Image` 均不被拼入模型提示。

### 四级流程

1. 本地策略与凭据：来源白名单、Profile/Cookie 恢复、本地登录及 TOTP 填写。
2. 被动等待：默认 5 次观察，页面满足成功证据直接返回，不调用模型。
3. 视觉交互：SoM + 遮罩截图 → 模型单动作 → 浏览器点击/拖动/非敏感输入/等待 → 本地复核。默认每轮最多 10 步；模型 `done` 绝不是成功证据。
4. 容错：单步瞬时错误有界继续，模型自动主备切换；仅使用该账号显式绑定的代理（整轮失败最多两个可用绑定代理），不继承未绑定/全局代理，未绑定代理的账号一律直连。已绑定代理全部失效或停用时禁止静默直连。只有连接级故障计入代理健康，模型失败不会误判代理损坏。

`Goal.Kind` 支持 `waf`、`turnstile`、`slider`、`oauth`、`browser_action` 及普通页面交互：

- `waf` 被动成功默认要求主文档 HTTP 2xx、ready 且无可见 challenge/login/OTP；站点可配置 `SuccessSelector` / `ChallengeSelector` 以避免歧义。
- 图形或滑块交互通过显式 `SuccessSelector` 或 `TokenSelector` 确认；不使用“模型说成功”作为证据。
- `oauth` 要求 `CallbackURL`、预期 `OAuthState`，精确匹配 scheme/host/path/state 后捕获 `code`。上层保留 PKCE/state 上下文并兑换授权码，本模块不猜测或伪造 Token 兑换。
- `browser_action` 要求 `ResponseURL`、`ResponseSuccessKey`。执行动作后匹配 URL 的成功 XHR/Fetch 响应必须包含指定顶层 JSON 布尔值 `true`，不以 HTTP 200 单独判成功。

`SolveDetailed` 返回 `Result`，包含目标站 `ChallengeSolution`、所有授权域的带域 `Cookies` 和可选 `SiteToken`。标准 `Solve` 只返回现有接口能表达的字段。`Persist` 回调可将完整结果 CAS 写回 Vault；失败不会返回成功。第三方同名 Cookie 不会混入目标站 `Solution.Cookies`。Phase 5 应使用 `SolveDetailed` 或 `Persist` 保存第三方轮换态，而不是把 OAuth Cookie 放入通用 HTTP Header。

## 安全和已知限制

- 密码、用户名、TOTP 只在匹配来源的本地浏览器填写；模型不能输入敏感字段。Prompt 仅传固定类别、元素几何和有限标签白名单，不传页面 URL、DOM 正文或任意字段值。
- 截图遮罩所有 input/textarea/contenteditable、敏感标记区域、已知凭据文本、Profile Cookie 文本、TokenSelector；跨来源 iframe 整体遮罩，保留外框 SoM 可点击位置。开放 Shadow DOM 可标注和交互；关闭的 Shadow DOM 不承诺可读。
- 任意恶意页面仍可能将未知凭据绘制到 canvas/图片；DOM 遮罩不能证明任意页面完全无敏感像素。只对授权且信任内容的页面开启外部 VLM；不要对无关私密页面使用截图。
- Stealth 兼容脚本为显式 `Config.Stealth` 开关，默认关闭；不含第三方服务专用规避技巧。
- 本地 Profile 持久化。共享远程 CDP 使用独立临时 BrowserContext，不接管远端默认用户 Profile；远端跨运行 Cookie 由 `Persist`/`Resolve` 加密导入导出，远端 localStorage 的持久化由部署方负责。
- HTTP(S) 代理认证仅响应 CDP 的 Proxy auth challenge，不向站点 Basic Auth 发送代理凭据。本地认证 SOCKS5 使用回环桥接，凭据不出现在启动参数；远程 CDP 的认证 SOCKS5 要求部署方在浏览器主机配置桥接，否则明确报错。
- 当前只处理同一标签页 OAuth 重定向链；新窗口 OAuth、复杂多因素硬件密钥、未配置的站点登录 UI 会有界失败，不会转成无限重试或人工等待。
- 不修改 server、web、account、provider 或迁移文件；运行时接线由 Phase 5 完成。

## 验证

```sh
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go build ./cmd/server
```

无 Chrome 的 CI 跳过真实 Rod smoke，保留 TOTP、存储、VLM HTTP、代理协议、SoM 解析、轨迹及 Mock Session solver 全链路测试。视觉自检通过两个随机顺序的左右交换红蓝图检测固定答案/忽略图像的端点；这是能力探测，不是模型能力的数学证明。
