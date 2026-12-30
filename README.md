# TunnelFly

TunnelFly 是一套基于 **WSS + yamux 反向隧道** 的内网穿透系统：被控端主动外连服务端，无需内网入站端口即可对外提供 HTTP/SSH/VNC 等 TCP 服务；访问端可通过公网端口映射或主机透明代理（TUN + 用户态 TCP/IP 栈）直接访问被控端内网资源。核心引擎全部为纯 Go（无 CGO），适配 Linux / 麒麟 / 龙芯与 Windows 平台。

> 本期不支持 FTP；文件传输请使用 SFTP（SSH 衍生）。

## 一、主要功能

- **中心路由隧道**：服务端统一承载 REST API、Agent WSS（`/tunnel/agent`）与 Visitor WSS（`/tunnel/visitor`），按 token 将访问端路由到目标被控端。
- **单服务公网端口映射**：Agent 声明暴露服务，服务端从端口池动态分配公网端口并监听、转发、回收；支持协议、来源 CIDR、并发与新建流速率限制。
- **主机透明代理**：Agent 声明可达内网网段，服务端计算「Agent 声明网段 ∩ token 网段 ACL」下发访问端；访问端创建 TUN 与分流路由，任意 TCP 应用直接输入内网 `IP:port` 即可穿透，不改默认网关，断线 fail-closed、退出清理路由。
- **认证、授权与审计**：Argon2id 口令哈希、12 小时 JWT、token 仅存加盐哈希、服务端与 Agent 双端目标白名单校验；连接/流/拒绝/流量全量审计落 SQLite。
- **Web 管理控制台**：总览、客户端、Token 与 ACL、用户管理、审计日志、系统设置六页，前后端分离部署。
- **Windows 桌面客户端**：Wails3 GUI + 托盘 + DPAPI 凭据加密 + GitHub Releases 检查更新/自动更新；WinTUN 与路由由 LocalSystem 特权服务隔离执行。

## 二、业务设计

### 1. 三类系统角色（端点视角）

| 角色 | 载体 | 职责 |
|---|---|---|
| **Admin（管理端）** | `tunnel-admin` 浏览器控制台 | 管理用户/角色、系统设置、客户端、Token 与 ACL、审计；签发授权 |
| **Agent（被控端）** | `tunnel-client` CLI / Windows GUI | 主动外连服务端，注册暴露服务与内网网段，接收并转发业务流；零特权 |
| **Visitor（访问端）** | `tunnel-client` CLI / Windows GUI + 特权服务 | 用账号 + token 与 Agent 配对，建立 TUN 与分流路由，发起访问请求 |

### 2. 用户角色（RBAC）

`users.role` 支持三个值，用于管理端与隧道登录：

| 角色 | 权限 | 使用方式 |
|---|---|---|
| `admin` | 全部读写管理权限（用户、设置、客户端踢下线/删除、Token 与 ACL 等） | 首次启动由 `tunnel-server/config.yml` 的 `admin_user` / `admin_password` 创建，负责初始化与系统管理 |
| `operator` | 当前实现与 `admin` 等价（均通过 `s.admin` 中间件和前端 `isAdmin()`） | 分配给日常运维人员，后续可按需收窄权限 |
| `user` | 只读管理接口（概览/设置/客户端/Token/审计），无写权限 | 查看运行状态，或作为 Agent/Visitor 的隧道登录账号（需配合 token 授权） |

登录 `tunnel-admin` 获取 JWT（12 小时）；Agent / Visitor 使用同一账号密码 + token 登录并签发含 `UserID / ClientID / TokenID / Role` 的 JWT，再建立 WSS 会话。Token 可绑定客户端、授权用户集合与网段 ACL，服务端在每条业务流打开前统一做 ACL 决策并记审计。

### 3. 安全与部署模型

- 全链路 TLS 1.3：编译时生成 CA 与 CA 签名的服务端证书，CA 内嵌于客户端、服务端证书内嵌于服务端（未显式挂载 `cert_file`/`key_file` 时自动使用），客户端无需配置证书；REST + WSS 共用 443 入口，公网端口池独立开放。
- 服务端与 Agent 双端校验 `(DstIP, DstPort)`，禁止越权与网段扫描；ACL 引擎含令牌桶限流与并发上限。
- Windows 访问端特权隔离：GUI 无管理员权限，仅 LocalSystem 服务持有 WinTUN，IPC 使用 SDDL ACL + 会话令牌校验。
- Docker Compose 部署为 `tunnel-server`（纯后端 `:8443`）与 `tunnel-admin`（nginx `:80` 同源反代 `/api`、`/tunnel`）两个容器，SQLite、自签证书与 `config.yml` 持久化在 `/data`。

## 三、目录结构

```
tunnel-fly/
├── tunnel-server/   # 独立 Go module：网关、REST API、ACL、SQLite、端口分配（详见其 README.md）
├── tunnel-client/   # CLI 守护进程 + Windows Wails3 桌面 GUI（详见其 README.md）
├── tunnel-admin/    # React + TS + Vite Web 控制台（详见其 README.md）
├── tests/           # 跨模块端到端集成测试（e2e_test.go）
├── docs/            # 需求澄清、可行性调研、总体架构、详细设计与协议、主机代理方案
├── .github/workflows/build.yml  # tunnel-client 构建与 Release 发布
└── docker-compose.yml           # tunnel-server + tunnel-admin 一键编排
```

## 四、快速开始

```bash
# 1. 准备服务端配置（首次启动会自动创建 admin 账号；TLS 证书在编译时生成并内嵌）
cp tunnel-server/config.yml.example tunnel-server/config.yml

# 2. 一键启动服务端与 Web 管理端
#    服务端 WSS/API: https://<host>:443   管理页面: http://<host>:8080
docker compose up -d --build

# 3. 用 config.yml 中的 admin_user / admin_password 登录管理页面
#    在「用户管理」创建 Agent/Visitor 账号，在「Token 与 ACL」创建配对 token
#    并绑定客户端、授权用户与网段端口策略

# 4. 启动被控端与访问端
cd tunnel-client
cp agent.yaml.example agent.yaml && cp visitor.yaml.example visitor.yaml
CGO_ENABLED=0 go build -o bin/tunnel-agent ./cmd/tunnel-agent
CGO_ENABLED=0 go build -o bin/tunnel-visitor ./cmd/tunnel-visitor
```

本地构建与测试：

```bash
(cd tunnel-server && GOWORK=off go test ./...)
(cd tunnel-client && GOWORK=off go test ./...)
(cd tunnel-client/desktop && GOWORK=off go test ./...)
(cd tests && go test ./...)
```

详细协议、表结构、端口与里程碑设计见 `docs/01-需求梳理与澄清.md` ~ `docs/05-访问端主机流量代理技术方案.md`；各子项目的使用与架构说明见对应目录下的 `README.md`。
