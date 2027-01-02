# TunnelFly

TunnelFly 是一套基于 **WSS + yamux 反向隧道** 的内网穿透与主机透明代理系统：被控端主动外连服务端，无需内网入站端口即可对外提供 HTTP / SSH / VNC 等 TCP 服务；访问端既可以通过**公网端口映射**访问单个服务，也可以在**持有同一主机ID + 配对 Token** 后创建 TUN 虚拟网卡与分流路由，直接输入内网 `IP:port` 透明访问被控端所在网段。核心引擎全部为纯 Go（`CGO_ENABLED=0`，无 CGO），覆盖 Linux / 麒麟 / 龙芯与 Windows 平台，并提供 React Web 管理控制台与 Windows Wails3 桌面客户端。

> 本期不支持 FTP；文件传输请使用 SFTP（SSH 衍生）或客户端内置的文件传输功能。

## 目录

- [截图预览](#截图预览)
- [一、主要功能](#一主要功能)
- [二、系统架构](#二系统架构)
- [三、开发说明](#三开发说明)
- [四、使用说明](#四使用说明)
- [五、常见问题与排查](#五常见问题与排查)
- [六、文档索引](#六文档索引)

## 截图预览

以下截图来自本地演示环境（服务端 + 2 个被控端 Agent + Windows 桌面客户端真实运行）。

### Web 管理控制台（tunnel-admin）

| 登录 | 总览 |
|---|---|
| ![登录](docs/screenshots/admin-login.png) | ![总览](docs/screenshots/admin-dashboard.png) |

| 客户端（主机ID / Token / 服务与网段） | 用户管理（RBAC） |
|---|---|
| ![客户端](docs/screenshots/admin-clients.png) | ![用户管理](docs/screenshots/admin-users.png) |

| 审计日志 | 系统设置 |
|---|---|
| ![审计日志](docs/screenshots/admin-audit.png) | ![系统设置](docs/screenshots/admin-settings.png) |

### Windows 桌面客户端（TunnelFly.exe）

| 系统设置 / 登录状态 | 被控端 Agent（已连接） |
|---|---|
| ![系统设置](docs/screenshots/desktop-system.png) | ![被控端 Agent](docs/screenshots/desktop-agent.png) |

| 访问端 Visitor（多目标被控端） | 文件传输 |
|---|---|
| ![访问端 Visitor](docs/screenshots/desktop-visitor.png) | ![文件传输](docs/screenshots/desktop-transfer.png) |

| 实时日志 |
|---|
| ![实时日志](docs/screenshots/desktop-logs.png) |

## 一、主要功能

- **中心路由反向隧道**：服务端在单一入口上同时承载 REST API、Agent WSS（`/tunnel/agent`）与 Visitor WSS（`/tunnel/visitor`），基于 yamux 多路复用，按「主机ID + 配对 Token」将访问端路由到目标被控端；被控端零特权、主动外连，无需公网 IP、端口映射或内网入站规则。
- **单服务公网端口映射**：Agent 在配置中声明暴露服务（协议、本地 `IP:port`、期望公网端口、来源 CIDR、并发/速率策略），服务端从端口池（默认 `10000-10100`）动态分配公网端口并监听、转发、回收；支持按服务做 ACL 决策。
- **主机透明代理（TUN + 用户态协议栈）**：Agent 声明可达内网网段并上报服务端，服务端将有效网段下发给持有同一主机ID + 配对 Token 的访问端；访问端创建 TUN 与分流路由，任意 TCP 应用直接访问内网 `IP:port` 即可穿透，**不修改默认网关**，断线 fail-closed、退出自动清理路由。
- **文件传输（P2P 直连优先，自动降级中转）**：访问端桌面客户端选择本机文件并点击「传输」，优先通过服务端信令交换端点，与 Agent 建立 TLS 1.3 双向证书指纹固定的 P2P 直连（文件字节不经过服务器，Agent 可选开启 UPnP IGD 自动端口映射，支持手工公网入口与 LAN 候选）；直连不可用时自动降级为 WSS + yamux 加密隧道中转。支持实时进度与取消、SHA-256 完整性校验、临时文件原子提交、重名自动追加序号不覆盖；被控端可配置接收目录与单文件大小上限（默认 4 GiB）。
- **认证、授权与审计**：Argon2id 口令哈希、12 小时 JWT、配对 Token 按主机ID域分离后存加盐哈希（另存 AES-GCM 密文供管理端授权查看）；服务端与 Agent 双端目标白名单校验；连接 / 流 / 拒绝 / 流量审计全量落库 SQLite。
- **Web 管理控制台**：总览、客户端（被控端 + 访问端在线会话）、用户管理、审计日志、系统设置五个页面；前后端分离部署，管理端可查看被控端上报的主机ID与配对 Token（查看记审计）。
- **Windows 桌面客户端**：Wails3 + React GUI，含系统配置/登录、被控端 Agent、访问端 Visitor、文件传输、实时日志五个功能页；托盘常驻、DPAPI 凭据加密、GitHub Releases 检查更新与自动更新；WinTUN 与路由操作由 LocalSystem 特权服务隔离执行。
- **跨平台交付**：服务端、CLI 与桌面端均纯 Go 构建，Agent 可一键交叉编译到 `linux/amd64`、`linux/arm64`、`linux/loong64`、`linux/386`、`windows/amd64`、`windows/arm64`、`darwin/amd64`、`darwin/arm64`；提供 Docker Compose 一键部署与 GitHub Actions 发布流程。

## 二、系统架构

### 1. 总体架构

![TunnelFly 总体架构](docs/screenshots/architecture.svg)

- **控制面与数据面统一走 WSS**：Agent 与 Visitor 都以 yamux Client 身份主动连接 `tunnel-server`，服务端为 yamux Server；一条 TLS 连接内可复用多条业务流，公网端口池的映射流量最终也通过 Agent 隧道回到被控端。
- **访问端与 Agent 的配对**：先登录用户账号，再提交「主机ID + 配对 Token」完成 Visitor 配对；服务端按主机ID定位客户端、校验主机域哈希后签发带 `UserID / ClientID / TokenID / Role` 的 JWT 并建立 WSS 会话。
- **P2P 只承载文件传输**：控制信令（注册端点、申请一次性 session/ticket、结果审计）仍走服务端，文件字节优先走访问端与 Agent 之间的 TLS 1.3 直连，失败自动回退服务端中转。

### 2. 核心组件

| 组件 | 技术栈 | 职责 | 目录 |
|---|---|---|---|
| 服务端 | Go（纯 Go 静态二进制、modernc SQLite） | 中心路由网关、REST API、ACL 决策、公网端口分配、审计、P2P 信令 | `tunnel-server/` |
| 客户端 CLI / 守护进程 | Go（Linux / 麒麟 / Windows） | 被控端 `tunnel-agent`、访问端 `tunnel-visitor`、Windows 特权服务 `tunnel-visitor-svc` | `tunnel-client/` |
| Windows 桌面客户端 | Wails3 + React + TypeScript | 被控端/访问端 GUI、文件传输、实时日志、托盘与自动更新 | `tunnel-client/desktop/` |
| Web 管理控制台 | React 18 + TypeScript + Vite | 管理页面 SPA，nginx 托管并同源反代 `/api`、`/tunnel` | `tunnel-admin/` |
| 端到端测试 | Go（独立 module） | 跨服务端/客户端模块的集成测试（含 P2P 直连与降级场景） | `tunnel-client/tests/` |

### 3. 三种数据通路

**① 公网端口映射（单服务）**

```text
外部客户端 → server:分配的端口 → ACL 决策 → Agent yamux 流 → Agent 二次白名单校验 → 本地服务
```

服务端按 `service_id` 校验来源 CIDR、并发与新建流速率，Agent 再按自身配置校验目标 `IP:port`，双向透传字节流。

**② 主机透明代理（网段）**

```text
访问端任意 TCP 应用 → TUN 虚拟网卡 + 分流路由 → 用户态 TCP/IP 栈（gVisor netstack）
  → WSS/yamux → 服务端（按主机ID + Token + 网段 ACL 决策） → Agent 二次校验 → 内网目标
```

访问端只接管被控端声明的网段路由，不改默认网关；网段冲突默认拒绝，隧道断开时 fail-closed 并清理路由。

**③ 文件传输（P2P 优先）**

```text
访问端选择文件 → 服务端信令申请一次性 session/ticket
  → 访问端并发拨号 Agent 候选端点 → TLS 1.3 双向证书指纹固定 + BIND 票据 + yamux 握手
  → 文件帧直传（SHA-256 校验、临时文件原子提交）
  └─ 直连失败（尚未发送文件字节）→ 自动降级为 WSS + yamux 服务端中转（冷却 60s 内直接中转）
```

### 4. 角色、权限与配对模型

**系统角色（端点视角）**

| 角色 | 载体 | 职责 | 特权要求 |
|---|---|---|---|
| **Admin（管理端）** | `tunnel-admin` 浏览器控制台 | 管理用户/角色、系统设置、客户端、审计；可查看被控端主机ID与配对 Token | 无 |
| **Agent（被控端）** | `tunnel-client` CLI / Windows GUI | 只需配置服务端地址与配对 Token（未配置启动报错）；自动生成并持久化主机ID（启动时打印到日志），上报主机ID + Token 登记，注册暴露服务与内网网段，接收并转发业务流 | **零特权**（无需 root / TUN / IP 转发） |
| **Visitor（访问端）** | `tunnel-client` CLI / Windows GUI + 特权服务 | 用账号 + 主机ID + Token 与 Agent 配对，建立 TUN 与分流路由，发起访问请求或文件传输 | Linux 需 `CAP_NET_ADMIN` / root；Windows 由 LocalSystem 服务持有 WinTUN |

**用户角色（RBAC）**

| 角色 | 权限 | 使用方式 |
|---|---|---|
| `admin` | 全部读写管理权限（用户、设置、客户端踢下线/删除、查看 Token 等） | 首次启动由 `config.yml` 的 `admin_user` / `admin_password` 创建，负责初始化与系统管理 |
| `operator` | 当前实现与 `admin` 等价（均通过 `s.admin` 中间件与前端 `isAdmin()`） | 分配给日常运维人员，后续可按需收窄权限 |
| `user` | 只读管理接口（概览/设置/客户端/审计），无写权限 | 查看运行状态，或作为 Agent/Visitor 的隧道登录账号 |

**主机ID 与 Token 配对**

- 主机ID 形如 `HOST-XXXX-XXXX-XXXX-XXXX`（64 位随机），由 Agent 首次启动自动生成并持久化（`$STATE_DIRECTORY/agent-state.json`，否则 `~/.config/tunnel-fly/agent-state.json`，权限 `0600`），启动时打印到日志；也可在配置中显式指定 `client.host_id`。
- 配对 Token 由被控端在配置文件中自行设置（任意非空字符串，建议 `tkn_` + 32 位十六进制高熵串），服务端只存 `HMAC(pepper, host_id \x00 token)` 加盐哈希（按主机ID域分离，因此不同主机可以使用相同 Token 字符串），另存 AES-GCM 密文供 admin/operator 查看。
- 同一主机ID + 同一 Token 重连复用同一客户端；同一主机ID 更换 Token 会被拒绝；访问端在管理端「客户端」页获取主机ID 与配对 Token 后即可连接。

### 5. 安全与部署设计

- **全链路 TLS 1.3**：构建时由 `build/gencert` 生成 CA 与 CA 签名的服务端证书；CA 内嵌于客户端二进制，服务端证书内嵌于服务端（未显式挂载 `cert_file` / `key_file` 时自动使用），客户端只需填写服务端地址、无需配置证书。客户端校验证书链但不校验证书主机名。
- **双端校验与限流**：服务端按已登记 Token、在线客户端、网段、来源 CIDR、并发上限与新建流速率做 ACL 决策；Agent 再按自身声明的服务与网段白名单做二次校验，防止伪造 `DstIP:DstPort`。ACL 引擎内置令牌桶限流。
- **凭据保护**：口令 Argon2id 哈希；JWT 12 小时过期（签名密钥可由 `jwt_secret` 指定，留空则自动生成并持久化到 SQLite）；访问端密码/Token 在桌面端经 Windows DPAPI 加密后落盘（`%APPDATA%\TunnelFly\config.json`）。
- **Windows 特权隔离**：GUI 以普通用户运行，仅负责配置与展示；WinTUN 适配器与分流路由集中在 LocalSystem 服务 `TunnelFlyVisitor`，通过命名管道 `\\.\pipe\tunnel-fly-visitor`（SDDL ACL + 调用者会话令牌校验）通信。
- **断线收敛**：访问端断线 fail-closed 并清理路由，网段冲突默认拒绝；Agent 按 `reconnect_min` → `reconnect_max` 指数退避自动重连，连接恢复后立即重置退避。
- **Docker Compose 部署**：`tunnel-server`（纯后端 `:8443`，宿主机默认映射 `1443`）与 `tunnel-admin`（nginx `:80`，宿主机 `8080`，同源反代 `/api`、`/tunnel`）两个容器；SQLite 持久化在 `tunnel-data` 卷，`config.yml` 挂载进容器 `/data/config.yml`。

### 6. 目录结构

```text
tunnel-fly/
├── tunnel-server/            # 独立 Go module：网关、REST API、ACL、SQLite、端口分配、P2P 信令
│   ├── protocol/ transport/ forward/ auth/ store/ acl/ server/
│   ├── certs/                # 构建期生成的 CA 与服务端证书/私钥（内嵌/默认加载）
│   └── README.md
├── tunnel-client/            # 独立 Go module：CLI 守护进程 + Windows 桌面 GUI
│   ├── cmd/                  # tunnel-agent / tunnel-visitor / tunnel-visitor-svc
│   ├── internal/             # protocol / transport / forward / agent / visitor / ipc / logging
│   ├── desktop/              # 独立 Go module：Wails3 + React/TS 桌面客户端
│   ├── build/                # agent.sh / agent.ps1 / cli.sh / gui.ps1 / installer.ps1 / verify.sh / gencert / agentpkg（安装包打包）
│   ├── tests/                # 独立 Go module：跨模块端到端测试（e2e_test.go）
│   └── README.md
├── tunnel-admin/             # React + TS + Vite Web 控制台（dist/ 提交到仓库供托管）
│   ├── src/pages/            # Dashboard / Clients / Users / Audit / Settings
│   ├── nginx.conf Dockerfile
│   └── README.md
├── docs/                     # 需求、调研、架构、协议、主机代理、文件传输、配对模型、P2P 设计
│   └── screenshots/          # README 截图与架构图
├── .github/workflows/build.yml  # 校验、CLI/桌面端构建与 GitHub Releases 发布
├── docker-compose.yml        # tunnel-server + tunnel-admin 一键编排
└── README.md
```

各子项目更详细的设计与接口说明见对应目录下的 `README.md`。

## 三、开发说明

### 1. 环境要求

| 工具 | 版本 | 用途 |
|---|---|---|
| Go | 1.26+ | 服务端、客户端 CLI、桌面端后端与测试 |
| Node.js | 22+ | `tunnel-admin` 与桌面端前端构建 |
| Docker / Docker Compose | 新版本 | 一键部署 `tunnel-server` + `tunnel-admin` |
| Wails3 CLI | `v3.0.0` | 构建/开发 Windows 桌面客户端（`go install github.com/wailsapp/wails/v3/cmd/wails3@v3.0.0`） |
| NSIS 3（可选） | 3.x | 打包 Windows 安装程序（`makensis` 需在 PATH 中） |
| WebView2 Runtime | Windows 10/11 自带 | 桌面客户端界面渲染 |

> 所有 Go 构建均需设置 `CGO_ENABLED=0` 与 `GOWORK=off`（各目录是独立 module，不依赖 go.work）。

### 2. 获取代码与初始化

```bash
git clone <仓库地址> tunnel-fly
cd tunnel-fly

# 服务端配置（首次启动会按 config.yml 创建 admin 账号）
cp tunnel-server/config.yml.example tunnel-server/config.yml

# 客户端配置样例（可选）
cd tunnel-client
cp agent.yaml.example agent.yaml
cp visitor.yaml.example visitor.yaml
# 也可直接由二进制生成完整带注释的配置样例：
#   tunnel-agent sample-config            # 输出到标准输出
#   tunnel-agent sample-config -o agent.yaml   # 写入文件（已存在需加 -force）
```

### 3. 服务端与 CLI 构建

```bash
# 服务端（纯 Go 静态二进制）
cd tunnel-server
GOWORK=off CGO_ENABLED=0 go build -o bin/tunnel-server .
./bin/tunnel-server -config config.yml

# 客户端 CLI
cd ../tunnel-client
GOWORK=off CGO_ENABLED=0 go build -o bin/tunnel-agent  ./cmd/tunnel-agent
GOWORK=off CGO_ENABLED=0 go build -o bin/tunnel-visitor ./cmd/tunnel-visitor

# 一键交叉编译（产物输出到 tunnel-client/dist/）
bash build/agent.sh                 # 仅 Agent：默认 8 个平台目标，并生成各系统安装包到 dist/packages/
bash build/agent.sh linux/amd64     # 只编译指定目标
bash build/cli.sh                   # Agent + Visitor + Windows 特权服务 + Agent 安装包
```

- Agent 默认目标：`linux/amd64`、`linux/arm64`、`linux/loong64`、`linux/386`、`windows/amd64`、`windows/arm64`、`darwin/amd64`、`darwin/arm64`，产物命名为 `dist/tunnel-agent-<os>-<arch>[.exe]`。
- 每个目标同时生成安装包到 `dist/packages/`：Linux 产出 `.deb`（Debian/Ubuntu/UOS/麒麟桌面）、`.rpm`（RHEL/CentOS/openEuler/Anolis/麒麟服务器）与通用 `.tar.gz`（含 `agent.yaml`、`agent.env`、`tunnel-agent.service` 与 `install.sh`），Windows 产出 `.zip`，macOS 产出 `.tar.gz`；设置 `NO_PACKAGE=1` 可跳过打包（详见 `tunnel-client/README.md`「四.4 安装包」）。
- Windows PowerShell 可使用行为一致的 `tunnel-client\build\agent.ps1`（`-Targets`、`-OutDir`、`-NoPackage`、`VERSION` 环境变量）。
- 版本号通过 `-ldflags "-X tunnel-client/internal/agent.agentVersion=<版本>"` 注入，会随 `agent/login` 上报并展示在管理端。

### 4. Web 控制台开发（tunnel-admin）

```bash
cd tunnel-admin
cp .env.example .env.dev       # 可选：配置 VITE_API_BASE / VITE_DEV_API_TARGET
npm ci --no-audit --no-fund
npm run dev                    # http://127.0.0.1:5173，/api 代理到 VITE_DEV_API_TARGET（默认 https://127.0.0.1:8443）
npm run build                  # tsc --noEmit && vite build，输出 dist/
```

- `dist/` 提交到仓库：既可由 `tunnel-admin` 的 Docker 镜像（nginx）托管，也可通过服务端 `web_dir` 直接托管。
- 前后端响应统一为 `{code, message, data}`，`code === 0` 为成功；认证失败/过期返回 `1001`，前端会清理本地会话并回到登录页。

### 5. Windows 桌面客户端构建（tunnel-client/desktop）

```powershell
# 方式一：批处理（Wails3 需在 PATH 中）
cd tunnel-client\desktop
build-desktop.bat
# 产物：desktop\bin\TunnelFly.exe、tunnel-visitor-svc.exe、wintun.dll（三者需放在同一目录）

# 方式二：仓库构建脚本（输出到 tunnel-client\dist\，可选打包 NSIS 安装程序）
pwsh tunnel-client\build\gui.ps1
pwsh tunnel-client\build\installer.ps1   # 仅重新打包安装程序（读取 dist/ 下已有产物）
```

- 桌面端前端位于 `tunnel-client/desktop/frontend/`（React + TS）；`wails3 generate bindings` 会重新生成 `frontend/bindings/`。
- `build/gui.ps1` 构建前会自动运行 `go run ./build/gencert` 生成/复用内嵌证书，并复制 WinTUN DLL、按需调用 NSIS 生成 `TunnelFly-setup-windows-amd64.exe`（设置 `TF_NO_INSTALLER=1` 可跳过安装包）。
- WinTUN DLL（`internal/visitor/wintun/wintun-amd64.dll` / `wintun-arm64.dll`）随源码纳管并通过 `//go:embed` 内嵌到特权服务；`dist/wintun.dll` 是构建产物，不应提交。

### 6. 证书与版本

- 构建期证书由 `tunnel-client/build/gencert` 生成：`tunnel-client/internal/transport/certs/ca.crt`（CA，内嵌到所有客户端）与 `tunnel-server/certs/`（CA 签名的服务端证书/私钥，内嵌到服务端）。
- 首次构建自动生成；后续构建复用同一套证书以保证两端匹配。需要轮换时执行：

  ```bash
  cd tunnel-client
  go run ./build/gencert -force          # 或设置 TUNNEL_PUBLIC_HOST=your.domain 追加 SAN
  ```

  轮换后必须**同步重新构建服务端与所有客户端**，否则旧客户端将无法连接新服务端。
- 桌面端版本号通过 `-X tunnel-client/desktop/internal/selfupdate.Version=<git describe>` 注入，启动 10 秒后及每 6 小时静默检查 GitHub Releases，下载 `TunnelFly.zip` 并按 `checksums.txt` 校验 SHA256 后替换重启。

### 7. 测试

```bash
(cd tunnel-server && GOWORK=off go test ./...)
(cd tunnel-client && GOWORK=off go test ./...)
(cd tunnel-client/desktop && GOWORK=off go test ./...)
(cd tunnel-client/tests && GOWORK=off go test ./...)   # 端到端集成测试（含 P2P 直连与降级）
```

全量校验脚本（Go vet/test、Wails bindings、前端构建、交叉编译）：

```bash
bash tunnel-client/build/verify.sh
```

### 8. CI 与发布

`.github/workflows/build.yml` 在 `push tags v*`、PR 与手动触发时运行：

1. **verify**：安装 Go 1.26、Node 22 与 Wails3，执行 `tunnel-client/build/verify.sh`。
2. **cli**：执行 `tunnel-client/build/cli.sh` 与 `tunnel-client/build/agent.sh` 构建各平台 CLI 产物与 Agent 各系统安装包（deb / rpm / tar.gz / zip）并上传归档。
3. **desktop**：在 `windows-latest` 上执行 `tunnel-client/build/gui.ps1` 构建桌面端与安装程序。

推送 `v*` 标签时会生成各平台归档、Agent 各系统安装包与 `checksums.txt` 并发布到 GitHub Releases，供桌面端自动更新与 Agent 安装使用。

### 9. 开发约定

- `tunnel-server/protocol` 与 `tunnel-client/internal/protocol` 是两份保持一致的协议实现（64 字节 `StreamHeader`、控制消息、错误码、P2P 消息字段）；修改协议时需同步两端并补测试。
- 新增隧道/文件传输行为时，同步更新 `docs/` 下对应设计文档与各子项目 README。
- 管理端与桌面端前端构建产物 `dist/` 会被 `go:embed` 或 Docker 直接使用；修改前端后请重新构建并提交 `dist/`。

## 四、使用说明

### 1. 部署服务端（Docker Compose，推荐）

```bash
# 1) 准备配置：按需修改 admin_password、public_host、port_start/port_end 等
cp tunnel-server/config.yml.example tunnel-server/config.yml

# 2) 启动服务端 + Web 管理端
docker compose up -d --build

# 3) 查看状态与日志
docker compose ps
docker compose logs -f tunnel-server
```

默认端口映射（可在 `docker-compose.yml` 调整）：

| 宿主机端口 | 容器 | 用途 |
|---|---|---|
| `1443` → `8443` | tunnel-server | REST API + Agent/Visitor WSS 隧道入口（可按需改为 `443:8443`） |
| `10000-10100` | tunnel-server | 公网服务端口池（需与 `config.yml` 中 `port_start`/`port_end` 一致） |
| `8080` → `80` | tunnel-admin | Web 管理控制台，nginx 同源反代 `/api` 与 `/tunnel` |

- `config.yml` 以只读方式挂载到容器 `/data/config.yml`，修改后执行 `docker compose restart tunnel-server` 生效；SQLite 数据保存在 `tunnel-data` 卷中。
- `admin_password` 留空时，服务端首次启动会随机生成管理员密码并打印到启动日志；`config.yml` 中默认指向 `/data/certs/...` 与 `/data/tunnel-server.db`（Docker 路径）。
- 健康检查：`https://<host>:1443/health` 返回 `{"code":0,"data":{"status":"ok"}}`。
- 非 Docker 直接运行二进制时，请把 `cert_file` / `key_file` / `db_path` 改为本机可写路径；`cert_file` / `key_file` 留空时服务端会自动把构建期内嵌证书写到 `db_path` 同级的 `certs/` 目录。

### 2. 登录管理控制台并创建访问端账号

1. 浏览器打开 `http://<host>:8080`，使用 `config.yml` 中的 `admin_user` / `admin_password` 登录（登录态 12 小时）。
2. 在「用户管理」中新建访问端账号（如 `operator` / `user` 角色），并设置初始密码、角色与启用状态。
3. 在「总览」查看在线被控端/访问端数、活跃数据流与客户端总数；在「客户端」查看被控端注册的暴露服务与主机代理网段、访问端在线会话、审计日志。
4. 「客户端 → 被控端」表格中可点击「查看 Token」查看并复制配对凭证（仅 `admin` / `operator`，查看操作记审计）；「详情」展开该客户端注册的暴露服务与网段；也可对客户端执行「强制下线」或「删除」。
5. 「系统设置」提供运行期可调参数的读写；监听地址、端口池、TLS 证书与管理员密码等通过 `config.yml` 配置。

### 3. 部署被控端 Agent（Linux / 麒麟，推荐 systemd）

**方式一：使用安装包（推荐）**

`bash tunnel-client/build/agent.sh` 会在 `tunnel-client/dist/packages/` 为每个目标生成安装包；Linux 安装包（`.deb` / `.rpm` / 通用 `.tar.gz`）已包含二进制、配置文件模板（`/etc/tunnel-fly/agent.yaml`、`/etc/tunnel-fly/agent.env`）与 systemd 单元（`/usr/lib/systemd/system/tunnel-agent.service`），Windows 为 `.zip`、macOS 为 `.tar.gz`（便携包，解压后按包内 `README.txt` 运行）：

```bash
# Debian / Ubuntu / 统信 UOS / 银河麒麟（桌面）
sudo dpkg -i tunnel-client/dist/packages/tunnel-agent_*_amd64.deb

# RHEL / CentOS / openEuler / Anolis / 银河麒麟（服务器）
sudo rpm -ivh tunnel-client/dist/packages/tunnel-agent-*.x86_64.rpm

# 通用 Linux（带 systemd）
tar -xzf tunnel-client/dist/packages/tunnel-agent-*-linux-amd64.tar.gz
sudo sh tunnel-agent-*-linux-amd64/install.sh
```

安装脚本会自动创建 `tunnel-fly` 系统用户与配置/状态/日志目录并执行 `systemctl daemon-reload`；随后编辑 `/etc/tunnel-fly/agent.yaml`（`server.address`、`routes`）与 `/etc/tunnel-fly/agent.env`（`TUNNEL_TOKEN=<配对 Token>`），执行 `sudo systemctl enable --now tunnel-agent` 即可（安装时已配置 Token 会自动启用并启动）。升级保留已有配置；卸载用 `apt remove` / `rpm -e` / `install.sh uninstall [--purge]`。

**方式二：手动安装**

```bash
# 构建或获取对应架构二进制（示例：amd64；龙芯用 linux/loong64）
bash tunnel-client/build/agent.sh linux/amd64
sudo install -m 0755 tunnel-client/dist/tunnel-agent-linux-amd64 /usr/local/bin/tunnel-agent

# 创建专用非特权用户与配置目录
sudo useradd --system --no-create-home --shell /usr/sbin/nologin tunnel-fly
sudo mkdir -p /etc/tunnel-fly
sudo chown root:tunnel-fly /etc/tunnel-fly && sudo chmod 0750 /etc/tunnel-fly
```

编辑 `/etc/tunnel-fly/agent.yaml`（最小配置）：

```yaml
server:
  address: "wss://tunnel.example.com:1443"
client:
  name: "kylin-workstation-01"
  token: "${TUNNEL_TOKEN}"      # 必填：配对 Token，未配置时启动报错
  # host_id 首次启动自动生成并打印到日志（如 HOST-1A2B-3C4D-5E6F-7A8B）
routes:
  - name: "office-lan"
    cidr: "192.168.1.0/24"
    port_policy: allow
    ports: "22,80,443,8080,3389"
    enabled: true
file_transfer:
  enabled: true
  receive_dir: "/var/lib/tunnel-fly/received"   # 运行用户需可写
  max_file_size: 4294967296                     # 默认 4 GiB
logging:
  level: info
  file: "/var/log/tunnel-fly/agent.log"
```

Token 通过环境变量注入（`${TUNNEL_TOKEN}` 由 Agent 启动时展开）：

```bash
sudo tee /etc/tunnel-fly/agent.env >/dev/null <<'EOF'
TUNNEL_TOKEN=tkn_replace_with_a_random_secret
EOF
sudo chown root:root /etc/tunnel-fly/agent.env && sudo chmod 0600 /etc/tunnel-fly/agent.env
```

使用仓库中的 `tunnel-client/tunnel-agent.service` 作为 systemd 单元（含 `User=tunnel-fly`、`StateDirectory=tunnel-fly`、`LogsDirectory=tunnel-fly`、`EnvironmentFile=-/etc/tunnel-fly/agent.env` 与 `NoNewPrivileges`/`ProtectSystem` 等加固项；安装包内使用同一份单元）：

```bash
sudo cp tunnel-client/tunnel-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tunnel-agent
journalctl -u tunnel-agent -f       # 查看 host_id=... 与连接/断开/重连日志
```

> 主机ID 状态文件默认保存在 systemd `StateDirectory` 提供的 `/var/lib/tunnel-fly/agent-state.json`（目录 0700、文件 0600）；如使用自定义单元，请保留 `StateDirectory=tunnel-fly` 或显式设置 `client.state_file`。

- Agent **无需 root / TUN / IP 转发**，只要求能出站访问服务端 WSS 端口与内网目标。
- 主机ID 保存在状态文件（`$STATE_DIRECTORY/agent-state.json`，默认 `~/.config/tunnel-fly/agent-state.json`），删除该文件可重新生成。
- 同一个物理/逻辑主机只运行**一个**被控端 Agent。
- 单服务端口映射可在 `agent.yaml` 中增加 `services:` 段（`name`、`protocol`、`local_ip`、`local_port`、`desired_public_port`、`enabled`），服务端会从端口池分配公网端口；完整样例见 `tunnel-client/agent.yaml.example` 或 `tunnel-agent sample-config`。

### 4. 使用 Windows 桌面客户端

**安装/启动**：运行 `TunnelFly-setup-windows-amd64.exe`（默认安装到 `C:\Program Files\TunnelFly`）或直接解压 `TunnelFly.zip` 到同一目录，确保 `TunnelFly.exe`、`tunnel-visitor-svc.exe`、`wintun.dll` 位于同一目录。

**首次配置与登录**

1. 打开「系统设置」，填写服务端地址（如 `wss://tunnel.example.com:1443`，以 `wss://` 开头），点击「保存并继续」。
2. 输入管理端创建的账号与密码登录；登录成功后页面显示当前用户与角色，可在此修改服务端地址或退出登录。密码经 DPAPI 加密保存在本机，下次启动回填登录表单。

**作为被控端（Agent）**

1. 切换到「被控端 Agent」，确认主机ID（自动生成并只读展示，可复制给访问端）与客户端名称。
2. 填写配对 Token，以及可访问网段、文件接收目录（默认 `%USERPROFILE%\Downloads\TunnelFly`）。
3. 点击「保存并启动」，状态变为「Agent 运行中」/「在线」，管理端「客户端」页即可看到该客户端。关闭主窗口后程序常驻托盘，隧道继续运行。

**作为访问端（Visitor）+ 文件传输**

1. 切换到「访问端 Visitor」，点击「+ 添加被控端」，填写名称、目标主机ID、配对 Token（可添加多个目标）。
2. 首次使用先点击「一键安装服务」（触发 UAC，注册并启动 LocalSystem 服务 `TunnelFlyVisitor`），状态卡片显示「IPC 已连接」。
3. 在目标行点击「连接」，加载服务端下发的有效网段后，即可在访问端主机直接访问该被控端内网地址（例如 `ssh user@192.168.1.10`、浏览器打开 `http://192.168.1.10:8080`）。
4. 「特权服务状态」卡片可查看 IPC/服务状态、停止/重启特权服务、清理残留路由；「代理参数（高级）」可调整 TUN、并发/速率限制等。
5. 「文件传输」页选择本机文件并点击「开始传输」，界面展示进度、传输通道（P2P 直连或服务端中转）、保存路径与 SHA-256 校验结果，可随时取消；同名文件自动追加序号不覆盖。
6. 「实时日志」汇总系统登录、被控端、访问端与特权服务日志（支持关键字过滤与自动滚动）；侧栏可检查更新。

### 5. 使用访问端 CLI（Linux / 麒麟）

```bash
cd tunnel-client
CGO_ENABLED=0 go build -o bin/tunnel-visitor ./cmd/tunnel-visitor
cp visitor.yaml.example visitor.yaml
# 编辑 visitor.yaml：server.address、auth.host_id、auth.username、auth.password、auth.token
sudo ./bin/tunnel-visitor -config visitor.yaml   # 需要 CAP_NET_ADMIN / root 创建 TUN 与路由
```

`visitor.yaml` 关键项：`auth.host_id` 为目标被控端主机ID，`auth.token` 为配对 Token；`mode: host_proxy`；`tun` 配置虚拟网卡地址（默认 `198.18.0.2/15`）、MTU 与断线策略；`limits` 配置并发流上限与新建流速率；`p2p` 控制文件传输直连超时与失败冷却；`logging` 配置日志级别与文件。

### 6. 文件传输说明

- 接收目录：被控端 `file_transfer.receive_dir`（Windows 桌面端在「被控端 Agent」页配置），单个文件上限默认 4 GiB。
- P2P 直连：Agent 默认监听随机高端口并上报候选端点；如需手工端口映射可在 `p2p.public_endpoints` 指定公网入口，或设置 `p2p.auto_nat_mapping: true` 尝试通过 UPnP IGD 自动映射。服务端 `config.yml` 中 `p2p.enabled` 可全局关闭 P2P（关闭后全部走中转）。
- 完整性：文件内容按 SHA-256 校验，先写临时文件再原子提交，取消或断线不会残留半截文件。

### 7. 配置项速查（tunnel-server/config.yml）

| 配置项 | 说明 |
|---|---|
| `listen` | REST API + WSS 隧道统一监听地址（默认 `0.0.0.0:8443`） |
| `cert_file` / `key_file` | 服务端证书与私钥路径；留空或文件缺失时使用构建期内嵌证书 |
| `public_host` | 对外公开主机名/IP（用于证书 SAN 与通知） |
| `db_path` | SQLite 数据库路径 |
| `port_start` / `port_end` | 公网服务端口池范围（与 Docker 端口映射保持一致） |
| `heartbeat_interval` / `max_streams_per_client` | 心跳间隔与单客户端最大并发流 |
| `admin_user` / `admin_password` | 首次启动创建的管理员账号；密码留空则随机生成并打印到日志 |
| `jwt_secret` | JWT 签名密钥；留空则自动生成并持久化到 SQLite |
| `web_dir` | 可选：直接托管 `tunnel-admin/dist` 静态目录（单进程部署） |
| `cors_origins` | 可选：允许跨域访问 API 的前端来源列表；留空仅同源 |
| `p2p.enabled` / `p2p.session_ttl` / `p2p.max_candidates` | P2P 文件传输开关、单次直连授权有效期、下发给访问端的最大候选端点数 |

## 五、常见问题与排查

- **Agent 启动即报错退出**：优先检查 `client.token` 是否配置（必填）；`server.address` 需以 `wss://` 开头且包含端口。
- **管理端提示主机ID 冲突 / Token 不匹配**：同一主机ID 只能绑定一个配对 Token；如更换了 Token，请删除状态文件重新生成主机ID，或在管理端删除旧客户端后重新登记。
- **访问端连接报 `open visitor service pipe ... The system cannot find the file specified`**：Windows 特权服务未安装或未运行，在「访问端 Visitor」页点击「一键安装服务」（触发 UAC）。
- **访问端一直登录失败 / 服务端日志 `visitor login rejected reason=invalid_host_id|token_mismatch`**：确认主机ID 与配对 Token 与目标被控端一致；若为升级后出现，通常是已安装的 `TunnelFlyVisitor` 服务仍在运行旧二进制，点击「一键安装服务」重装并重启服务。
- **报 `Error loading wintun.dll DLL: The specified module could not be found`**：将 `wintun.dll` 放到服务/GUI 同目录后重试连接（无需重启服务）。
- **访问端能连接但打不开内网地址**：检查被控端 Agent 是否声明了对应 `routes` 网段与端口策略、访问端是否已显示服务端下发的有效网段，以及访问端本机是否以管理员/特权服务方式创建了 TUN。
- **Linux systemd 启动失败 `status=217/USER`**：单元中的 `User=` / `Group=` 账号不存在，按第 3 节补建 `tunnel-fly` 账号并授权目录后重启；`status=203/EXEC` 通常是二进制路径或执行权限问题。
- **Docker 部署后外部无法访问映射端口**：确认云安全组/防火墙已放行 `1443`（或 `443`）与 `10000-10100` 端口池，且 `config.yml` 的 `port_start`/`port_end` 与 `docker-compose.yml` 的端口映射一致。
- **端口池充足但仍分配失败**：检查对应端口是否已被其他进程占用，或缩小/调整 `port_start`..`port_end` 范围后重启服务端。

## 六、文档索引

| 文档 | 内容 |
|---|---|
| [docs/01-需求梳理与澄清.md](docs/01-需求梳理与澄清.md) | 需求背景、角色与范围界定、关键问题澄清 |
| [docs/02-技术可行性调研.md](docs/02-技术可行性调研.md) | 技术选型与可行性分析 |
| [docs/03-总体架构设计.md](docs/03-总体架构设计.md) | 总体架构、模块划分与部署模型 |
| [docs/04-详细设计与协议规范.md](docs/04-详细设计与协议规范.md) | 协议帧格式、控制消息、表结构、API 与配置细节 |
| [docs/05-访问端主机流量代理技术方案.md](docs/05-访问端主机流量代理技术方案.md) | TUN + gVisor netstack、分流路由与冲突策略 |
| [docs/06-客户端文件传输业务与技术设计.md](docs/06-客户端文件传输业务与技术设计.md) | 文件传输业务流程、帧格式与安全设计 |
| [docs/07-被控端主机ID与Token配对模型设计.md](docs/07-被控端主机ID与Token配对模型设计.md) | 主机ID 生成持久化、Token 域分离哈希与配对流程 |
| [docs/08-P2P直连文件传输技术方案.md](docs/08-P2P直连文件传输技术方案.md) | P2P 直连信令、TLS 指纹固定、UPnP 与降级策略 |
| [tunnel-server/README.md](tunnel-server/README.md) | 服务端业务模型、架构、API 与配置 |
| [tunnel-client/README.md](tunnel-client/README.md) | 客户端角色、GUI 功能、交叉编译、systemd 部署与排查 |
| [tunnel-admin/README.md](tunnel-admin/README.md) | Web 控制台页面、权限、开发与部署 |
