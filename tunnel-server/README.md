# tunnel-server

TunnelFly 服务端：独立 Go module（`module tunnel-server`），纯后端，负责中心路由、WSS/yamux 隧道网关、REST 管理 API、ACL 决策、公网端口分配与 SQLite 持久化。可独立编译和 Docker 构建，不依赖 CGO。

## 一、业务设计

### 1. 核心业务模型

| 概念 | 说明 |
|---|---|
| 用户（User） | 管理控制台与隧道登录账号，密码 Argon2id 哈希，登录签发 12 小时 JWT；`role` 为 `admin` / `operator` / `user`，`status` 可启停用 |
| 被控端（Agent） | 主动外连 `GET /tunnel/agent`（WSS），注册客户端信息、暴露服务与可达网段；无需内网入站端口 |
| 访问端（Visitor） | 通过 `POST /api/v1/visitor/login` 用账号 + 目标主机ID + 配对 token 配对，连接 `GET /tunnel/visitor`，由服务端中心路由到对应被控端 |
| 主机ID（host_id） | 被控端 Agent 自动生成的唯一标识（`HOST-XXXX-XXXX-XXXX-XXXX`，64 位随机），是客户端身份主键；同一主机ID + 同一 token 重连复用同一客户端 |
| Token | 被控端在配置文件中配置的配对凭证（不限制格式与长度，任意非空字符串即可，首尾空白会被去除；建议 `tkn_` + 32 位十六进制以保持高熵），仅存按主机ID域分离的加盐哈希 `HMAC(pepper, host_id \x00 token)`，因此不同主机可使用相同 token 字符串；另存 AES-GCM 密文供管理端查看；同一主机ID换 token 会被拒绝 |
| 服务（Service） | Agent 声明的单服务映射（协议、本地 IP:port、期望公网端口、来源 CIDR/并发/带宽策略）；服务端从 `port_start..port_end` 分配公网端口并动态监听 |
| 网段路由（Route） | Agent 声明的内网 CIDR + 端口策略，下发给持有同一主机ID + 配对 token 的访问端，实现「直接输内网 IP:port」透明代理 |
| 审计（Audit） | 记录连接、流打开/关闭、拒绝原因（含 `src/dst IP:port`、用户/客户端/服务/路由 ID、字节数、时长） |

### 2. 用户角色与权限

| 角色 | 管理 API 权限 | 典型用法 |
|---|---|---|
| `admin` | 全部读写：用户增删改查/角色分配、系统设置、踢下线、删除客户端、审计查询 | 首次启动由 `config.yml` 的 `admin_user` / `admin_password` 创建，负责系统管理 |
| `operator` | 当前实现中与 `admin` 等价（均通过 `s.admin` 中间件与前端 `isAdmin()`） | 可作为日常运维账号分配，后续可按策略收窄权限 |
| `user` | 只读：概览、设置读取、客户端/服务/路由、审计查询；所有写操作返回 `admin role required` | 仅查看状态与审计，或作为 Agent/Visitor 的隧道登录账号 |

被控端 Agent 无需账号密码：在配置文件中配置服务端地址与配对 token（未配置 token 时被控端启动报错），首次启动自动生成主机ID并持久化（启动时打印到控制台日志），在 `POST /api/v1/agent/login` 上报主机ID + token；服务端按主机ID登记/复用客户端（归属首个 admin），同一主机ID + token 幂等，同一 token 字符串可用于不同主机（哈希按主机ID域分离），同一主机ID换 token 返回冲突。管理端 admin/operator 可通过 `GET /api/v1/clients/{id}/token` 查看被控端配对 token（记 `view_token` 审计），客户端列表只返回 `host_id` 不返回明文。访问端用户先登录账号，再在 `POST /api/v1/visitor/login` 提交 `{username, password, host_id, token}`，服务端按主机ID定位客户端、校验主机域哈希后签发带 `UserID / ClientID / TokenID / Role` 的 JWT，再建立 WSS 会话。

### 3. 两种接入模式

1. **公网端口映射（单服务）**：外部客户端连接服务端分配的公网端口 → 服务端按 `service_id` 做 ACL 决策 → 在 Agent yamux 会话上打开流 → Agent 二次校验目标白名单并拨号本地服务 → 双向透传。
2. **主机透明代理（网段）**：访问端创建 TUN 虚拟网卡并按服务端下发的「该被控端声明网段」配置分流路由 → 任意 TCP 应用直接访问内网 IP:port → 服务端与 Agent 双重校验目标后转发。

## 二、架构设计

### 1. 目录结构

```
tunnel-server/
├── main.go / config.go / config_test.go   # 入口与 config.yml 加载、内嵌构建时 TLS 1.3 证书
├── certs/                                 # 编译时生成的 CA 与 CA 签名的服务端证书/私钥
├── protocol/   # 64B StreamHeader、控制消息、错误码、编解码
├── transport/  # WSS/TLS 服务端与拨号、yamux 会话封装、心跳
├── forward/    # 全双工字节流中继、缓冲池、限速
├── auth/       # Argon2id、JWT 签发/校验、Bearer 解析、端口/策略解析
├── store/      # SQLite（modernc.org/sqlite）仓储与迁移，纯 Go 无 CGO
├── acl/        # 权限决策引擎：token、CIDR、端口策略、并发与新建流速率令牌桶
├── server/     # 路由注册、认证中间件、隧道网关、端口分配器、REST API、可选静态托管
└── Dockerfile  # golang:1.26-alpine 构建 linux/amd64 静态二进制（构建目标 .）
```

### 2. 运行时与请求路径

- **统一入口**：单一 HTTPS 监听（默认 `:8443`，Docker 映射宿主机 `443`）承载 REST API（`/api/v1/*`）、Agent WSS（`/tunnel/agent`）、Visitor WSS（`/tunnel/visitor`）、健康检查（`/health`）；公网端口池默认 `10000-10100`。
- **会话模型**：Session Registry 维护 `client_id → {yamux.Session, user_id, token_hash, services[], routes[], last_seen, stats}`；Agent=`yamux.Client`、Server=`yamux.Server`；Visitor=`yamux.Client`、Server=`yamux.Server`。
- **统一授权**：每条业务流打开前经 `acl.Engine.Authorize` 决策（已登记 token 与绑定客户端、服务/网段状态、协议、来源 CIDR、并发数与新建流速率），结果写入审计。
- **安全**：全链路 TLS 1.3、口令 Argon2id、JWT 12h、token 仅存哈希、服务端与 Agent 双端目标白名单、断线 fail-closed；`tunnel-client/build/gencert` 在编译时生成 CA 与服务端证书，CA 内嵌于客户端、服务端证书内嵌于服务端，未显式挂载 `cert_file`/`key_file` 时由服务端写入 `db_path` 同级 `certs/` 并加载，客户端无需配置证书。

## 三、快速开始

```bash
cp config.yml.example config.yml
# 按需编辑 listen / db_path / admin_user / admin_password / port_start..port_end / cors_origins

GOWORK=off CGO_ENABLED=0 go build -o bin/tunnel-server .
./bin/tunnel-server -config config.yml
```

Docker Compose（在仓库根目录执行）：

```bash
cp tunnel-server/config.yml.example tunnel-server/config.yml
docker compose up -d --build
```

主要 REST API：`POST /api/v1/auth/login`、`GET/PUT /api/v1/settings`、`GET/POST/PUT/DELETE /api/v1/users`、`GET/DELETE /api/v1/clients`、`POST /api/v1/clients/{id}/disconnect`、`GET/POST /api/v1/clients/{id}/services|routes`、`GET /api/v1/clients/{id}/token`（查看被控端配对 token，admin/operator）、`POST /api/v1/agent/login`（Agent 上报主机ID与配对 token）、`POST /api/v1/visitor/login`（凭主机ID + 配对 token 连接被控端）、`GET /api/v1/audit`、`GET /api/v1/stats/overview`。所有业务接口（除登录与健康检查）要求 `Authorization: Bearer <JWT>`。

测试：`GOWORK=off go test ./...`。更完整的协议与部署设计见仓库 `docs/` 目录。
