# Auto Checkin Hub

站内融合标志位于 `internal/web/static/brand-mark.svg`。右侧 Sub2API 交错 S 形轮廓与渐变色参照其上游 `Wei-Shaw/sub2api` 的 `assets/logo.svg`，并简化适配 16px favicon。New API 上游标志位于 `QuantumNous/new-api` 的 `web/public/logo.png`，官方文档说明 Logo 与商标不属于代码开源许可且保留所有权利，因此没有复制该图；工作区也没有可复用素材。左侧是本项目绘制的蓝色 N 字形。来源：`https://github.com/Wei-Shaw/sub2api/blob/main/assets/logo.svg`、`https://github.com/QuantumNous/new-api/blob/main/web/public/logo.png`、`https://github.com/QuantumNous/new-api-docs/blob/main/LICENSE`。

独立运行的 NewAPI / Sub2API 授权账号自动签到中心。单个零 CGO Go 二进制包含 SQLite、AES-256-GCM Vault、中文控制台、调度与重试、浏览器/VLM 交互及多渠道通知。不依赖原站数据库，不需要 Node 运行时。


## 架构与数据流

1. **控制台 / HTTP API**：独立管理员 Bearer 鉴权；站点账号与管理员身份完全分离。
2. **Account Service / Scheduler → Runner**：每日排程、抖动、重启补查、单账号任务去重、全局请求间隔；最多 3 次重试。
3. **NewAPI / Sub2API Provider**：优先 HTTP，自动刷新 Token、查询余额/订阅/模型/健康度，执行 API 或登录签到。
4. **ChallengeSolver**：HTTP 返回挑战后，使用可信账号 ID 从 Vault 恢复授权配置。WAF 或 Turnstile 交互验证全部由视觉模型完成，视觉模型无法完成时才会人工确认。普通登录流程仍可使用本地登录和 TOTP。页面观察、待交互、业务确认分别记录，页面可见或 HTTP 200 不代表签到成功。
5. **Vault CAS → Provider 重试**：保存 HTTP 轮换态并重新加载版本后继续签到；并发修改不会被旧结果覆盖。浏览器签到只依据站点网络或 DOM 业务结果确认成功或已签，缺少业务确认时保留待确认状态。OAuth code 在浏览器回调请求发出前截获，由 Provider 兑换，避免二次消费。
6. **通知 / 审计**：批次结束发送成功/已签/失败与奖励明细，重试耗尽发告警；轨迹加密截图默认关闭，启动及每天清理，默认保留 7 天内最新 300 条记录。

`internal/` 按 `account`、`engine`、`provider`、`solver`、`browser`、`llm`、`notify`、`storage`、`auth`、`web` 分层。测试使用本地 Mock HTTP/浏览器，不会自动调用真实第三方站点或付费模型。

## 快速开始：单二进制

需要 Go **1.27.5+**。运行不需要 CGO；真实浏览器使用本机 Chrome/Chromium/Edge。

```sh
cp config.example.yaml config.yaml
export ACH_AUTH_ADMIN_TOKEN='请替换为至少32字节的随机令牌'
CGO_ENABLED=0 go build -trimpath -o auto-checkin-hub ./cmd/server
./auto-checkin-hub -config config.yaml
```

访问 `http://127.0.0.1:8080`，使用管理员令牌登录。也可设置 `ACH_AUTH_ADMIN_PASSWORD`。未配置管理员凭据会拒绝启动。

Windows PowerShell：

```powershell
$env:ACH_AUTH_ADMIN_TOKEN = '请替换为强随机令牌'
$env:CGO_ENABLED = '0'
go build -o auto-checkin-hub.exe ./cmd/server
.\auto-checkin-hub.exe
```

可执行 `./auto-checkin-hub -healthcheck` 检查已运行服务。首次启动自动创建 `data/hub.db` 和 `data/master.key`；备份时需同时保留主密钥和完整 SQLite 数据（建议停机备份或 SQLite backup API，不要只复制活跃 WAL 模式的主文件）。

## Docker Compose

`Dockerfile` 提供双目标：

- **full（默认）**：Alpine + 静态 Go 二进制 + Chromium + 中文字体 + Xvfb（原生 go-rod CDP 单引擎）；UID/GID `10001` 非 root。
- **lite**：同一静态二进制，不带浏览器；适合纯 HTTP 签到部署。不要依赖自动下载浏览器。

```sh
# Linux 挂载目录须允许容器 UID 10001 写入；不需要 chmod 777。
mkdir -p data
sudo chown 10001:10001 data
export ACH_AUTH_ADMIN_TOKEN='请替换为强随机令牌'
docker compose up -d --build
docker compose ps
docker compose logs --tail=100 hub
```

默认仅发布到宿主机回环 `127.0.0.1:8080`，挂载 `./data:/app/data`，启用 init、512 MiB shared memory、健康检查和自动重启。公网访问必须放在 HTTPS 反向代理及访问控制之后。

本地 Chromium 默认无头运行。要在 Linux 上启用有头模式，在 Compose 的 `.env` 设置 `ACH_IMAGE_TARGET=full`、`ACH_BROWSER_HEADFUL=true`，然后执行 `docker compose up -d --build hub`。Rod 通过 `xvfb-run -a` 启动 Chromium，不需要宿主机显示器。

同一进程的定时与手动签到共用一个浏览器名额。`browser_action` 任务排队后开始计时，API 和登录签到可以并行，遇到需要浏览器的验证时才排队。获得名额后会保留到该任务结束，包含重试。

```sh
# 单独构建两个目标
docker build --target lite -t auto-checkin-hub:lite .
docker build --target full -t auto-checkin-hub:full .
```

Chromium 沙箱默认开启。宿主机须支持非特权 user namespace，不要把服务改成 root 或开放 privileged。单实例运行，不能让多个进程共享同一 SQLite/Profile 数据目录。不再支持远程共享 CDP（配置非空 `ACH_BROWSER_CDP_URL` / `browser.cdp_url` 会在启动校验阶段直接 fail-fast 报错）。

## 账号配置

### NewAPI

控制台「账号与签到」→ 添加账号 → NewAPI，填写 HTTPS 根地址，先「探测站点能力」。支持：

- PAT / 访问 Token；必要时附加 `user_id`（New-Api-User）。
- 账号密码，兼容旧版及 v2 加密登录。
- `cookie` 和可选 `refresh_cookie`（NewAPI 的 `new_api_refresh`）。
- GitHub / LinuxDO OAuth：`oauth_provider` 与该身份站的 `oauth_cookie`；Cookie 不会发往其他身份站。

`api` 模式先查当日签到状态，再提交；`login` 模式通过同日赠额或余额增量验证。只完成登录而没有可信领取证据不会报告签到成功。

### Sub2API（新老版本）

先探测 `/api/v1/settings/public`，旧版降级 health/setup/首页。支持：

| 认证方式 | 加密凭据 |
| --- | --- |
| `token` | `access_token`、可选 `refresh_token`，也可只绑定 Refresh Token |
| `password` | `email` 或 `username`、`password`；可选 `totp_secret` 自动 TOTP |
| `cookie` | `cookie`，建议同时保存可续期的 Token/账号密码 |
| `oauth` | `oauth_provider=github/linuxdo`、`oauth_cookie` |

- **api**：可指定 `checkin_path`；默认依次尝试常见签到接口，POST-only 二开会尝试状态路径与本地日期防重。
- **login**：重新登录，比较余额/订阅剩余额度增量。
- **browser_action**：可指定 `checkin_page_path`、`checkin_path`；浏览器点击后必须观察该 API 响应的顶层 `success: true`，Provider 再验证余额增量。若站点不提供该成功信号，需按授权站点实际协议扩展适配器，不能仅凭 HTTP 200 判成功。

余额按 USD 显示，内部配额为 micro USD；「刷新数据」或后台自动同步会采集可用模型、订阅额度/到期时间与近 24h 请求健康条。缺失数据保持未知/无采样，不模拟健康统计。

### 浏览器会话与登录配置

`ACH_BROWSER_BIN` 指定本地浏览器路径。Profile 位于 `data_dir/profiles/<账号身份哈希>`，每账号隔离，带域 Cookie 由 Vault 恢复。

本地 Chromium Profile 在此目录持续保存浏览器管理的 Cookie、localStorage、IndexedDB 与站点状态；请持久化并限制 `data_dir`，不要在账号间复制 Profile。关闭本地浏览器时会等待 Chromium 退出并释放 Profile 锁，再释放该账号的会话名额；正常容器重启后同一账号会复用原 Profile。浏览器保留 Chromium 原生 UA、Client Hints、平台、语言、时区及图形/音频实现，不按每次签到生成随机指纹；自动化标记仅通过移除 `enable-automation` 默认开关并禁用 `AutomationControlled` Blink feature 处理。站点仍可因 Cookie 到期、出口 IP 或其自身策略要求重新验证。

登录控件有常用自动选择器，可通过账号 `credentials` 配置 `login_username_selector`、`login_password_selector`、`login_otp_selector`、`login_submit_selector`、`challenge_success_selector`、`challenge_selector`、`challenge_token_selector`。

当 SPA（如 OpenMinds 类站点）在页面脚本启动前从浏览器存储读取登录态时，可用 `browser_token_storage_key` 指定 localStorage 的 Token **键名**（例如 `auth_token`），也可用 `browser_session_token_storage_key` 指定 sessionStorage 键名（例如 `gy_tok`）。配置后，浏览器会在首次进入该账号站点来源、页面脚本执行前写入 `access_token`，同时可写：

- `browser_user_storage_key`：将 `user_id` 以原始字符串写入指定 localStorage 键（例如 `user_id`）。
- `browser_user_json_storage_key`：将 `user_id` 以 JSON `{"id":...}` 写入指定 localStorage 键（例如 `auth_user`）。

预注入只允许当前账号的精确 `base_url` 来源，不写入第三方 OAuth 来源，也不注入 iframe；注入脚本会在首次加载目标来源页面后立即移除，之后站点自行刷新 Token 不会被重复覆盖。常驻浏览器在每次新的签到租约开始前，都会按 Vault 当前值重新装载注入脚本，因此 Token 轮换后下次签到会自动使用新值。仅填写键名，不要填写 Token 内容；未配置 Token 键名或缺少访问 Token 时不会注入存储。浏览器确认登录/签到成功后，会优先读取 `browser_session_token_storage_key` 指定的 sessionStorage 键，为空时再回退读取 `browser_token_storage_key` 指定的 localStorage 键，并 CAS 保存到 `access_token`；没有配置不会猜测或枚举存储。标准 Turnstile 使用 `input[name="cf-turnstile-response"]`；一次性 Token 仅用于当前重试。

OAuth 只支持同一标签页授权流程；硬件密钥、新窗口、多步非标准 IdP 登录可能失败。第三方来源来自本地可信配置而非网页提示，模型无法扩大访问白名单。

## VLM、代理与通知

### 视觉模型

「视觉模型」配置单一启用的 OpenAI-compatible `base_url`、`model`、`api_key` 和开关。每次交互读取最新配置，无需重启。视觉自检发送两张随机顺序红蓝合成图验证端点是否真正读图；失败会明确返回，不宣称所有模型都支持视觉。

密码、Cookie、TOTP 只用于本地填写；模型收到脱敏截图和元素几何，不能输入秘密字段。外部 VLM 仍属于数据出站：仅对信任且授权的网站启用。页面把秘密画到 canvas/图片时，DOM 遮罩不能保证完整覆盖。可在「系统设置 → 审计与证据」开启加密保存脱敏截图（独立保存于 `evidence_preferences`），启动默认值由 `evidence.save_screenshots` 或 `ACH_EVIDENCE_SAVE_SCREENSHOTS`（兼容旧名 `ACH_BROWSER_SAVE_SCREENSHOTS`）指定。默认只保存结构化动作、坐标、模型、耗时和结果，不保存模型自由文本。

### 代理池

支持 HTTP(S) / SOCKS5，均支持无密码与用户名密码认证；用户名密码拆分加密，列表不回显密码。代理不会全局自动生效：仅在账号编辑页为目标公益站显式绑定专属代理（`accounts.proxy_id`）后才对该账号生效，未绑定代理的账号一律直连，不受其他代理启用或健康状态影响。已绑定代理的账号在站点探测、余额/用量/模型刷新、签到、纯 HTTP OAuth 回放与浏览器过检时全部强制走该代理，代理停用、缺失或不健康时报错而不会静默直连。升级时自动幂等将历史 `proxies.auth_ciphertext.account_id` 迁移至 `accounts.proxy_id`（不覆盖已有绑定）。连续 3 次连接失败标记不健康，编辑保存可重置健康。

### 通知渠道

所有渠道可测试、编辑和禁用，敏感字段留空保留原值；要清除或改类型请删除后重建。

| 类型 | 非敏感 `config` | 加密 `secrets` |
| --- | --- | --- |
| `telegram` | `chat_id`、可选 `api_base_url` | `bot_token` |
| `feishu` | 无 | `webhook_url`、可选 `signing_secret` |
| `wecom` | 无 | `webhook_url` |
| `webhook` | 可选 `hmac_header`（默认 `X-Ach-Signature`） | `webhook_url`、`headers_json`、`hmac_secret` |

通用 Webhook 为 JSON POST `{text, source, sent_at}`，可选签名是原始 UTF-8 请求体的 HMAC-SHA256，Header 为 `sha256=<hex>`。飞书签名遵循 timestamp + secret 的官方算法。禁止 HTTP 重定向携带通知或凭证；HTTP 2xx 内的业务失败码也算失败。通知失败写入脱敏日志，不影响已完成的签到结果；当前不提供持久消息队列或送达保证。

「全部签到」是一批，Scheduler 同一轮到期账号是一批，手动单账号是一批，批次完成立即发汇总。不同排程/抖动产生的多批会分别推送，不冒充跨时区统一日结。异常告警在重试耗尽时发送（不是每次重试），并不自动无限重试。

## 配置与 API

环境变量优先于可选 `config.yaml`。

| 配置 | 环境变量 | 默认值 |
| --- | --- | --- |
| `server.addr` | `ACH_SERVER_ADDR` | `127.0.0.1:8080` |
| `data_dir` | `ACH_DATA_DIR` | `./data` |
| `master_key` | `ACH_MASTER_KEY` | 首次生成 `data/master.key` |
| `auth.admin_token` / `auth.admin_password` | `ACH_AUTH_ADMIN_TOKEN` / `ACH_AUTH_ADMIN_PASSWORD` | 必须至少一个 |
| `schedule.checkin_at` | `ACH_SCHEDULE_CHECKIN_AT` | `09:00` |
| `schedule.jitter_minutes` | `ACH_SCHEDULE_JITTER_MINUTES` | `10` |
| `schedule.timezone` | `ACH_SCHEDULE_TIMEZONE` | `Asia/Shanghai` |
| `schedule.min_spacing_minutes` | `ACH_SCHEDULE_MIN_SPACING_MINUTES` | `15`（同站点+同代理出口最小错峰间隔） |
| `schedule.waf_retry_delays_minutes` | — | `[15,30,60]`（Aliyun WAF 冷却阶梯） |
| `schedule.waf_max_daily_retries` | `ACH_SCHEDULE_WAF_MAX_DAILY_RETRIES` | `3`（账号时区当日上限） |
| `browser.bin` | `ACH_BROWSER_BIN` | 自动探测本机浏览器（原生 go-rod CDP 单引擎） |
| `browser.headful` / `browser.stealth` | `ACH_BROWSER_HEADFUL` / `ACH_BROWSER_STEALTH` | `false` / `true` |
| `browser.disable_gpu` | `ACH_BROWSER_DISABLE_GPU` | `false`（低内存宿主机设为 `true` 附加 `--disable-gpu` 与 `--disable-software-rasterizer`，默认保持 WebGL 伪装） |
| `browser.fingerprint_platform` | `ACH_BROWSER_FINGERPRINT_PLATFORM` | 空字符串自动映射；`off` 关闭 `--fingerprint*` 参数注入 |
| `browser.resident_idle_ttl` | `ACH_BROWSER_RESIDENT_IDLE_TTL` | `15m`（`0` 关闭自动回收） |
| `solver.timeout` / `solver.vlm_timeout` | `ACH_SOLVER_TIMEOUT` / `ACH_SOLVER_VLM_TIMEOUT`（兼容旧名 `ACH_VLM_TIMEOUT`） | `5m` / `90s`，环境变量也支持整数秒 |
| `solver.vlm_max_tokens` | `ACH_SOLVER_VLM_MAX_TOKENS`（兼容旧名 `ACH_VLM_MAX_TOKENS`） | `2048`，范围 64–16384 |
| `evidence.save_screenshots` | `ACH_EVIDENCE_SAVE_SCREENSHOTS`（兼容旧名 `ACH_BROWSER_SAVE_SCREENSHOTS`） | `false`，以控制台 `evidence_preferences` 为准 |
| `evidence.challenge_trace_retention_days` | `ACH_EVIDENCE_CHALLENGE_TRACE_RETENTION_DAYS` | `7` |
| `evidence.challenge_trace_max_rows` | `ACH_EVIDENCE_CHALLENGE_TRACE_MAX_ROWS` | `300` |

> 说明：所有布尔/整数/时长环境变量统一严格校验，非法值将在启动阶段直接 fail-fast 报错；`ACH_BROWSER_CDP_URL` / `browser.cdp_url` 已废弃，配置非空值将 fail-fast 报错；`ACH_BROWSER_AGENT_BIN` / `ACH_AGENT_BROWSER_BIN` / `browser.agent_browser_bin` 及静态常驻账号配置（`ACH_BROWSER_PERSISTENT_ACCOUNT_IDS` / `browser.persistent_account_ids`）已废弃，启动时打印弃用日志并忽略，浏览器自动化统一使用原生 `go-rod` CDP，常驻仅由登录/验证阻塞自动原地提升。

定时签到按归一化 `base_url` 和 `proxy_id` 分组，直连账号共用直连出口。同组排程默认至少间隔 15 分钟，服务重启、错过多个时段和自动补签时也按实际派发时间错峰。手动签到与「全部签到」仍由用户主动触发。

定时签到在 HTTP 请求或浏览器签到预检中遇到明确的 `aliyun_waf` 标记时，状态显示为「冷却后补签」。默认依次等待 15、30、60 分钟，站点要求更长的 `Retry-After` 时遵守该时长。每天按账号时区最多预约 3 次，次数与补签时间一起持久化。冷却会跨日、次数已用完或需要人工交互时，保留人工接管入口。补签前本轮已成功的账号会跳过重复签到。

通过 `/api/v1/settings` 保存排程时，未传的错峰和补签参数沿用现有值。`waf_retry_delays_minutes` 接受三个 1–1440 之间的整数，次数上限大于 3 时沿用最后一级时长。

服务启动时、每次求解结束后以及每 24 小时均按配置的 `challenge_trace_retention_days` 与 `challenge_trace_max_rows` 清理过检审计记录及其加密截图。先删除超过保留天数的记录，再按时间保留所有账号合计最新的指定条数。

排程优先级：环境变量与 `config.yaml` 仅作为首次启动的初始默认值；控制台保存后以 SQLite `settings["schedule"]` 为运行时唯一真源（重启自动沿用）。保存全局排程默认只更新全局默认排程与后续新建账号，仅在显式勾选「同时覆盖所有现有账号的排程」（`apply_to_all_accounts: true`）时才批量覆写已有账号排程。主密钥支持 32 字节原始值、64 位 hex 或 Base64；不要在已有数据库上更换，否则密文不可解密。

普通浏览器任务按需共用一个 Chromium 进程，每个账号任务创建独立 BrowserContext，并通过该 context 的代理绑定隔离直连/代理账号；最后一个普通任务关闭时进程退出。自动签到/登录在 WAF、Cloudflare/Turnstile、TOTP 或登录阻塞且自动处理失败时，会保留并自动常驻到达阻塞页的同一个 BrowserContext/page，并将其 Chromium 进程从普通池摘出、关闭同进程的其他任务 context；后续普通任务启动新池。自动常驻标记保存于 SQLite，服务重启后下次任务会按账号隔离 Profile 创建专属浏览器。常驻会话不设 idle timeout，但全局最多保留 1 个常驻 Chromium；打开另一个常驻账号时，会按最近使用时间淘汰最久未使用的空闲实例，淘汰前保存加密会话状态并保留账号 Profile（由共享池提升的临时 Profile 会移回账号稳定路径），下次需要时按需重开并恢复登录态；正在签到或人工接管中的实例不会被淘汰，若唯一名额被占用则本次打开失败并等待后续重试。除上述全局容量淘汰外，常驻会话仅在显式重置、浏览器进程失效、代理/来源配置变化或服务/容器重启时关闭或替换。管理员可通过 `GET /api/v1/browser/sessions` 查看 resident/alive/active 与最近确认的登录/挑战状态，通过 `DELETE /api/v1/browser/sessions/{id}` 重置空闲会话，并在账号出现登录/验证阻塞时用 `POST /api/v1/browser/sessions/{id}/ticket` 获取 30 秒有效的一次性票据，再连接 `GET /api/v1/browser/sessions/{id}/stream?ticket=...` 进行同源 WebSocket 页面接管。断线重连会重新申请票据；服务端只在连续确认同源、已加载且无登录/挑战表单的应用页面后释放接管租约并恢复签到，接管票据/流的时限不会使 resident 浏览器过期。

除 `/health`、`/auth/login` 外，下列路径均在 `/api/v1` 下且需要 `Authorization: Bearer <token>`：

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/health` | 健康探针，无敏感信息 |
| POST | `/auth/login` | 管理员凭据换取 12h Session |
| GET / PUT | `/settings` | 全局默认排程（可选 `apply_to_all_accounts: true` 批量覆盖现有账号） |
| GET / PUT | `/preferences` | 仪表盘后台自动同步间隔（`auto_refresh_seconds`） |
| GET / PUT | `/evidence-preferences` | 脱敏过程截图保留开关（`retain_redacted_screenshots`） |
| GET | `/browser/sessions` | 持久浏览器状态 |
| DELETE | `/browser/sessions/{id}` | 重置空闲持久浏览器 |
| POST | `/browser/sessions/{id}/ticket` | 创建短时一次性人工接管票据 |
| GET | `/browser/sessions/{id}/stream?ticket=...` | 同源 WebSocket 页面图像与受限输入流 |
| GET | `/system/info` | 版本、Provider、浏览器配置状态（不探测远端连通） |
| GET / POST | `/accounts` | 账号列表/创建 |
| PUT / DELETE | `/accounts/{id}` | 编辑/删除 |
| POST | `/accounts/{id}/checkin`、`/accounts/{id}/refresh` | 签到/采集 |
| GET | `/accounts/{id}/logs`、`/jobs`、`/jobs/{id}` | 历史和任务 |
| POST | `/checkin/run-all`、`/providers/probe` | 全量任务/站点探测 |
| GET / POST | `/llm-providers`、`/proxies`、`/notify-channels` | 配置列表/创建 |
| PUT / DELETE | `/{上述资源}/{id}` | 编辑/删除 |
| POST | `/llm-providers/{id}/test`、`/notify-channels/{id}/test` | 视觉自检/测试通知 |
| GET | `/challenge-traces?account_id=1&limit=100&since=<RFC3339>` | 过滤审计记录，最多 1000 条 |

列表不返回密钥明文。`config` 采用字段白名单；账户凭据不回传。HTTP 配置端点只能由可信管理员使用，它们会访问管理员配置的网络目标；不适合作为多租户公共代理。

控制台「后台自动同步」按保存的 `dashboard_preferences.auto_refresh_seconds` 在服务进程中运行，`0` 关闭，可选 15 分钟、30 分钟、1 小时、2 小时（900、1800、3600、7200 秒）；设置修改通过事件通道实时生效（无每秒轮询 SQLite），不依赖浏览器页面，启动时会立即运行首轮同步。每轮顺序刷新所有启用账号的资料、用量、请求健康/记录和模型，不执行签到或启动浏览器。跨账号统计缓存错峰更新：24 小时窗口每 `max(15 分钟, 已配置同步间隔)` 更新，7 天窗口每 6 小时更新，30 天窗口每天更新。NewAPI 汇总按每页 100 条读取请求记录，窗口分页上限分别为 20、60、100 页，因此 30 天汇总不会跟随短间隔反复全量扫描；Sub2API 优先读取聚合仪表盘接口。NewAPI 的单账号健康统计仍按既有实现每轮最多读取 50 页 30 天记录与 20 页近 24 小时错误记录；高流量账号使用很短同步间隔时，上游请求量会相应较高。页面自动计时器只读取账号和统计缓存，手动「刷新数据」与「刷新统计」仍立即请求上游。

## 安全与运维

- SQLite WAL、外键，AES-256-GCM AAD 绑定记录身份；账号轮换使用原子 CAS。
- `master.key`、SQLite 和浏览器 Profile 都是敏感数据；Profile 不是 Vault 密文，目录必须仅服务账号可读。Windows 使用严格 ACL，备份也需要加密。
- 控制台 Session 仅保存在标签页 `sessionStorage`；退出清除。不要把 Token 放到 URL、日志或提交到 Git。
- 使用 TLS、防火墙、反向代理登录限速；不要把管理 API、Webhook 接收器或 CDP 无保护地暴露公网。
- 外部站点/VLM/通知不可用会有界失败；无人值守不意味着承诺绕过所有验证。截图/通知可能携带运营信息，请自行评估第三方服务数据政策。
- SIGTERM 停止 HTTP，取消 Runner 浏览器和退避，等待任务退出后关闭数据库。任务历史持久保存；进程内任务 ID 不跨重启。

## 验证与 CI

```sh
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go build -o auto-checkin-hub ./cmd/server
node --check internal/web/static/app.js
node --check internal/web/static/admin.js
# 仅 race 检测需要开启 CGO，产品构建仍保持零 CGO。
CGO_ENABLED=1 go test -race ./...
```

CI 在 push/PR 执行以上检查并构建 lite/full 镜像。集成测试覆盖：Mock 站点挑战 → 真正 Solver 状态机 → Vault CAS 回写 → NewAPI/Sub2API 成功签到 → Webhook 汇总；还包含通知签名、业务失败码、重定向拒绝、配置 CRUD/脱敏、视觉自检与 7 天清理。真实浏览器 smoke 在未发现 Chrome 的环境会跳过；外部生产站点的兼容性仍需用授权测试账号验收。
