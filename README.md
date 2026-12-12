# Auto Checkin Hub

独立运行、零 CGO 的公益站自动签到框架。支持每日排程与补查、单账号并发门控与重试、加密账号管理、NewAPI / Sub2API 适配器、统计缓存及中文管理控制台。

## 当前阶段

- **Phase 1**：配置、SQLite/WAL、AES-256-GCM Vault、凭证版本 CAS、管理员鉴权与统一 Provider/ChallengeSolver 契约。
- **Phase 2**：NewAPI Provider、每日调度与重启补查、自动签到/重试、账号 API、用量和健康度缓存、嵌入式中文控制台。
- **Phase 3（本分支）**：Sub2API 新 / 老版探测、JWT / Refresh Token 自动轮换与降级重登、OAuth / TOTP、余额与订阅、三种签到模式。
- **后续阶段**：浏览器挑战求解、通知渠道及更丰富的用量分析。

NewAPI 支持 PAT、账号密码（兼容 v2 加密）、站点 Cookie、GitHub/LinuxDO OAuth 会话，支持标准接口签到和登录即签到。凭证始终通过 Vault 加密后保存。

## Sub2API 兼容与账号绑定

控制台选择 **Sub2API** 后可探测 `/api/v1/settings/public`；旧站自动改用 `/health`、`/setup/status` 或首页，并返回 `legacy` 能力画像。上游不一定提供签到 API；社区二开可使用 `credentials.checkin_path` 指定相对路径，默认依次尝试 `/api/v1/user/checkin`、`/api/v1/checkin`、`/api/v1/users/checkin`、`/api/user/checkin`。

账号 `credentials` 支持以下参数（均加密存储，列表 API 不回传明文）：

| 认证方式 | 参数 |
| --- | --- |
| `token` | `access_token`、可选 `refresh_token`（也可只绑定 Refresh Token） |
| `password` | `email` 或 `username`、`password`；可选 `totp_secret` 自动生成 2FA 码，或一次性 `totp_code` |
| `oauth` | `oauth_provider` 为 `github` / `linuxdo`、`oauth_cookie` 为对应第三方登录会话 |
| `cookie` | `cookie`；可附加 `refresh_token` 或密码 / OAuth 凭据用于续期 |

- `api`：先查询当天状态再提交，解析奖励；本地成功日期也会加密保存，避免重试重复领取。仅有 POST 的二开尝试 `checkin_path/status`。
- `login`：重新登录或刷新会话，比较余额或订阅剩余额度增量；没有可验证增量不会误报成功。
- `browser_action`：保存领取前的额度基线，生成 `ChallengeRequest`，由注入的 `ChallengeSolver` 操作页面；重试时验证真实额度增量。可用 `checkin_page_path` 指定页面路径。

JWT 临期（45 秒）或 401 优先刷新双 Token；旧版没有刷新端点或 Refresh Token 已失效时，自动使用保存的密码 / OAuth 凭据重新登录。刷新结果由服务层和调度引擎使用存储 CAS 写入，包括刷新后其他接口失败的情况。只有单个失效 JWT 且没有续期凭据时，适配器无法凭空获得新会话，会转为结构化浏览器认证挑战。

OAuth 优先纯 HTTP 回放，兼容 GET / POST start、callback、站点状态 Cookie 以及回调 fragment 中的双 Token。第三方 Cookie 只发送到可信对应 IdP；WAF、Turnstile、授权确认页与非预期跳转都会转成结构化挑战，而非提示人工处理。**Phase 3 不包含浏览器执行器**：没有配置求解器时任务保留为 `challenge_required`，Phase 4 接入后可无人值守接管。

余额显示保留小数，公共 `Quota` / 用量 `Quota` 使用百万分之一美元（`metadata.quota_unit=micro_usd`）。`Profile.metadata` 包含 `subscription_quota`、`subscription_used_quota`、`subscription_expires_at`、可选 `subscription_reset_at`。用量优先 dashboard v2 并降级旧版 stats / 日志；24h 健康度只从带时间的真实请求或服务端分桶计算，不凭总量虚构 48 个采样点；无法获取时对应桶保持 0。

## 构建与启动

需要 Go 1.27.5 或更新版本。项目使用纯 Go `modernc.org/sqlite`，CGO 必须关闭。

```sh
cp config.example.yaml config.yaml
export ACH_AUTH_ADMIN_PASSWORD='请替换为强密码'
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go build -o auto-checkin-hub ./cmd/server
./auto-checkin-hub -config config.yaml
```

Windows PowerShell：

```powershell
Copy-Item config.example.yaml config.yaml
$env:ACH_AUTH_ADMIN_PASSWORD = '请替换为强密码'
$env:CGO_ENABLED = '0'
go test ./...
go build -o auto-checkin-hub.exe ./cmd/server
.\auto-checkin-hub.exe -config config.yaml
```

配置文件可以缺省；服务监听地址默认为 `127.0.0.1:8080`。启动前必须通过 `ACH_AUTH_ADMIN_TOKEN` 或 `ACH_AUTH_ADMIN_PASSWORD` 配置管理员凭据；未设置时服务会拒绝启动。

### 配置项与环境变量

| YAML 配置 | 环境变量 | 默认值 |
| --- | --- | --- |
| `server.addr` | `ACH_SERVER_ADDR` | `127.0.0.1:8080` |
| `data_dir` | `ACH_DATA_DIR` | `./data` |
| `master_key` | `ACH_MASTER_KEY` | 未设置时首次启动生成 `data_dir/master.key` |
| `auth.admin_token` | `ACH_AUTH_ADMIN_TOKEN` | 无 |
| `auth.admin_password` | `ACH_AUTH_ADMIN_PASSWORD` | 无 |
| `schedule.checkin_at` | `ACH_SCHEDULE_CHECKIN_AT` | `09:00` |
| `schedule.jitter_minutes` | `ACH_SCHEDULE_JITTER_MINUTES` | `10` |
| `schedule.timezone` | `ACH_SCHEDULE_TIMEZONE` | `Asia/Shanghai` |

`ACH_MASTER_KEY` / `master_key` 接受 32 字节原始值、64 位十六进制或 Base64/Base64URL 编码的 32 字节密钥。环境变量优先于配置文件，再优先于本地密钥文件。密钥文件和 SQLite 数据库均应纳入安全备份；丢失主密钥后，已有密文无法解密。

服务监听地址默认仅绑定回环接口。若需在可信网络内远程访问，请在反向代理上配置 TLS 和访问控制，并显式设置 `server.addr`；不要通过 URL 参数传递令牌。

## API

| 方法 | 路径 | 鉴权 | 用途 |
| --- | --- | --- | --- |
| `GET` | `/api/v1/health` | 否 | 健康状态 |
| `POST` | `/api/v1/auth/login` | 否 | 通过 `admin_token` 或 `password` 登录并换取短期 Bearer Session |
| `GET` | `/api/v1/settings` | 是 | 读取全局签到排程 |
| `PUT` | `/api/v1/settings` | 是 | 校验、持久化并应用到账号的签到排程 |
| `GET` | `/api/v1/system/info` | 是 | 服务版本及已注册 Provider 能力 |
| `GET` / `POST` | `/api/v1/accounts` | 是 | 查询、新建账号（秘密仅在创建/编辑请求中传入） |
| `PUT` / `DELETE` | `/api/v1/accounts/{id}` | 是 | 更新或删除账号 |
| `POST` | `/api/v1/accounts/{id}/checkin` | 是 | 提交单账号签到任务；重复提交合并到同一账号任务 |
| `POST` | `/api/v1/accounts/{id}/refresh` | 是 | 刷新账号档案、余额、模型与用量/健康度缓存 |
| `GET` | `/api/v1/accounts/{id}/logs` | 是 | 查询该账号最近 30 天签到历史 |
| `POST` | `/api/v1/checkin/run-all` | 是 | 提交全部启用账号的签到任务 |
| `POST` | `/api/v1/providers/probe` | 是 | 探测站点 Provider 能力 |
| `GET` | `/api/v1/jobs`、`/api/v1/jobs/{id}` | 是 | 查询运行中的任务状态与进程内任务记录 |

敏感 API 使用 `Authorization: Bearer <token>`；Session Token 由主密钥派生的 HMAC-SHA256 密钥签名，默认 12 小时过期。内嵌控制台将 Session Token 保存在当前标签页的 `sessionStorage`。

## 存储与安全

- SQLite 使用 `modernc.org/sqlite`，开启 WAL、外键约束和幂等迁移。
- 保险箱使用 AES-256-GCM；凭证的 AEAD associated data 绑定到账户 ID 与凭证名，篡改或跨记录挪用将解密失败。
- `PutCredential` 使用版本 CAS：新建传入 `expectedVersion=0`；更新传入读取到的版本号。版本不匹配返回 `storage.ErrVersionConflict`。
- `master.key` 首次通过独占创建写入，POSIX 系统使用 `0600` 模式；Windows 部署应确保数据目录 ACL 仅允许可信账户访问。建议将该文件与数据库一起安全备份。
- 服务配置和日志不回显管理员密码、令牌或主密钥。

## 开发验证

```sh
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go build ./cmd/server
node --check internal/web/static/app.js
```
