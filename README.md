# Auto Checkin Hub

独立运行、零 CGO 的公益站自动签到框架。Phase 1 提供可启动的 Go HTTP 服务、加密 SQLite 存储、控制台鉴权、嵌入式中文单页控制台，以及供后续站点适配实现的统一 Provider 契约。

## 当前阶段

- **Phase 1（本分支）**：配置、SQLite/WAL、AES-256-GCM Vault、凭证版本 CAS、管理员鉴权、基础控制台 API 与 Provider/ChallengeSolver 接口。
- **后续阶段**：NewAPI 与 Sub2API Provider 实现、任务调度、自动保活、浏览器挑战求解、用量采集与通知渠道。

目前 `/api/v1/settings` 保存并展示排程配置；Phase 1 尚未执行实际签到任务，也尚未内置 NewAPI/Sub2API Provider。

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
| `GET` | `/api/v1/settings` | 是 | 读取签到排程偏好 |
| `PUT` | `/api/v1/settings` | 是 | 校验并持久化签到排程偏好 |
| `GET` | `/api/v1/system/info` | 是 | 服务版本及已注册 Provider 能力 |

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
CGO_ENABLED=0 go build ./cmd/server
```
