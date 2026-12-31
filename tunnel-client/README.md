# tunnel-client

TunnelFly 客户端：包含纯 Go 的 Linux/麒麟/Windows CLI 守护进程，以及独立的 Windows Wails3 桌面 GUI 模块（`tunnel-client/desktop`）。负责反向隧道连接、暴露服务/网段声明、流量转发与访问端主机透明代理。

## 一、业务设计

### 1. 两个业务角色

| 角色 | 运行位置 | 职责 | 特权要求 |
|---|---|---|---|
| **被控端 Agent** | 内网主机（Linux CLI / Windows 桌面 GUI） | 每个客户端只运行**一个**被控端 Agent：用登录用户账号 + 密码与该客户端的 token 连接服务端 `wss://.../tunnel/agent`，声明可访问网段；接收业务流并拨号本地目标 | **零特权**：无需 root、TUN 或 IP 转发 |
| **访问端 Visitor** | 访问端主机（Linux CLI / Windows 特权服务 + GUI） | 可添加多个**目标被控端**（各自名称 + token，对应不同的被控端客户端），选择其中一个连接 `wss://.../tunnel/visitor`；创建 TUN 与分流路由，让任意 TCP 应用直接访问被控端内网 IP:port | Linux 需 `CAP_NET_ADMIN` / root；Windows 由 LocalSystem 服务持有 WinTUN |

业务模型：**系统配置**（服务端地址 / CA / TLS 全局生效）→ **用户登录**（用户行为，与 token 无关）→ **单被控端 Agent**（一个客户端只有一个 Agent，设置该客户端的 token 即可运行，可访问网段上报到服务端）。两端均通过同一服务端中心路由（Q1=A）通信，访问端的目标 token 对应一个被控端客户端。服务端收到被控端上报的网段后下发到对应访问端（未在管理端配置显式 `token_route_acl` 时，token 默认继承其被控端上报的全部网段；配置显式 ACL 后按 ACL 收窄）。

### 2. 两种工作模式

1. **单服务端口映射**：Agent 在 `agent.yaml` / GUI 中声明 `{协议, 本地 IP:port, 服务名, 期望公网端口}`；服务端分配公网端口，外部连接经服务端 ACL 决策后由 Agent 本地 `net.DialTimeout` 转发。
2. **主机透明代理（网段）**：Agent 声明 `routes`（CIDR + 端口策略）并上报服务端，服务端将有效网段下发给持有同一配对 token 的访问端；访问端通过 TUN + gVisor netstack + 分流路由接管目标网段流量，不改默认网关，断线 fail-closed、退出清理路由、冲突默认拒绝。

### 3. 桌面 GUI 业务功能

Windows 桌面端（`desktop/`）分为四个功能页：
- **系统配置 / 登录**：全局服务端地址与用户登录/退出；用户名和密码经 Windows DPAPI 加密保存在本机并回填登录表单，已配置服务端地址时启动自动登录，无需重复输入；TLS 证书在编译时生成并内嵌，无需配置。登录成功后自动启动本机被控端 Agent，管理端「客户端」页立即显示该客户端在线（若无配对 token 则自动生成并保存）。
- **被控端 Agent**：直接复用系统配置的服务端地址与登录会话，无需在本页再次输入地址或登录；仅配置本客户端唯一的被控端 Agent（名称 + 自行设置/一键生成的配对 token + 可访问网段），启动时将 token 上报服务端登记绑定，同步校验握手并展示失败原因，支持启动/停止；旧多被控端配置首次启动自动取第一端迁移。
- **访问端 Visitor**：复用系统配置的服务端地址与登录会话，添加多个目标被控端（各自名称 + token，代表不同的远端被控端客户端），点击「连接」切换当前目标；特权服务通过命名管道 IPC 上报运行状态与服务端下发的有效网段。
- **实时日志**：查看隧道事件；另含托盘常驻与最小化运行、GitHub Releases 检查更新与自动更新。

## 二、架构设计

### 1. 目录结构

```
tunnel-client/
├── cmd/
│   ├── tunnel-agent/        # Linux/麒麟/Windows 被控端守护进程入口
│   ├── tunnel-visitor/      # Linux/麒麟访问端守护进程入口（TUN + netstack）
│   └── tunnel-visitor-svc/  # Windows LocalSystem 特权服务（//go:build windows）
├── internal/
│   ├── protocol/            # 与服务端一致的 64B StreamHeader、控制消息、端口策略
│   ├── transport/           # WSS/TLS 拨号、内嵌 CA 校验、yamux 会话、心跳
│   │   └── certs/ca.crt     # 编译时生成并内嵌的 CA 证书（由 build/gencert 产出）
│   ├── forward/             # 双向字节流中继、限速、缓冲池
│   ├── agent/               # 反向隧道、服务/网段注册、控制流与双端白名单校验
│   ├── visitor/             # token 配对、TUN + gVisor netstack、分流路由、本地监听
│   └── ipc/                 # Windows 命名管道 IPC（SDDL ACL + 会话令牌校验）
├── desktop/                 # 独立 Go module：tunnel-client/desktop（Wails3 + React/TS）
│   ├── main.go / *_service.go / config.go / types.go
│   ├── internal/selfupdate/ # GitHub Releases 更新检查/自动更新（Wails v3 updater）
│   ├── frontend/            # React SPA、bindings/、dist/（//go:embed）
│   └── build/               # Wails3 平台打包模板、图标、manifest
├── build/                   # cli.sh / gui.ps1 / verify.sh / gencert（本地与 CI 共用）
├── tests/                   # 独立 Go module：tunnel-client/tests（e2e_test.go）
└── .github/workflows/       # 仓库根目录 build.yml 调用上述脚本
```

### 2. 关键架构约束

- **特权隔离**：Windows GUI 为普通用户进程，仅负责配置与展示；WinTUN 句柄与路由操作集中在 `tunnel-visitor-svc`，两者通过带 SDDL ACL 与调用者会话令牌校验的命名管道通信。
- **双端校验**：服务端按已登记配对 token/在线客户端/CIDR/配额做主决策；Agent 再按自身声明的服务与网段白名单做二次校验，防止伪造 `DstIP:DstPort`。
- **纯 Go 构建**：CLI 与 Windows GUI 均使用 `CGO_ENABLED=0` 交叉编译，适配 amd64 / arm64 / loong64 与国产 CPU 平台；嵌入前端资源通过 `//go:embed all:frontend/dist`。
- **更新机制**：GUI 构建时通过 `-X tunnel-client/desktop/internal/selfupdate.Version=<git describe>` 注入版本；启动 10s 后及每 6 小时静默检查 GitHub Releases，支持侧边栏/托盘手动检查，下载 `TunnelFly.zip` 并按 `checksums.txt` 校验 SHA256 后替换重启。

## 三、快速开始

Agent 配置模板见 `agent.yaml.example`，Visitor 配置模板见 `visitor.yaml.example`：

```bash
# Linux/麒麟被控端
cp agent.yaml.example agent.yaml   # 填写 server.address、auth 用户凭据与自行设置的配对 token，以及 routes（可访问网段）
CGO_ENABLED=0 go build -o bin/tunnel-agent ./cmd/tunnel-agent
sudo ./bin/tunnel-agent -config agent.yaml

# Linux/麒麟访问端（需 CAP_NET_ADMIN）
cp visitor.yaml.example visitor.yaml
CGO_ENABLED=0 go build -o bin/tunnel-visitor ./cmd/tunnel-visitor
sudo ./bin/tunnel-visitor -config visitor.yaml

# Windows 被控端/访问端桌面 GUI（需 wails3 v3.0.0、Node 22）
cd desktop && build-desktop.bat
# 产出 bin\TunnelFly.exe、bin\tunnel-visitor-svc.exe 与 bin\wintun.dll，三者必须放在同一目录
```

一个客户端只运行一个被控端 Agent。`agent.yaml` 只需 `server.address`、`auth.username/password/token` 即可运行，`routes` 可选（上报到服务端后下发到访问端），`services` 为可选的单服务端口映射。旧的多端 `ends:` 配置不再使用；桌面端首次启动时会自动取旧配置中的第一个被控端迁移。

**Windows 访问端特权服务**：GUI 通过命名管道 `\\.\pipe\tunnel-fly-visitor` 控制 LocalSystem 服务 `TunnelFlyVisitor`。若启动代理报 `open visitor service pipe ... The system cannot find the file specified`，说明该服务未安装或未运行；在「访问端」页面点击「一键安装服务」（触发 UAC），或以管理员身份执行页面显示的 `sc.exe create/start` 命令。请确保 `tunnel-visitor-svc.exe`、`TunnelFly.exe` 与 `wintun.dll`（官方 WireGuard WinTUN 0.14.1，与系统架构匹配）位于同一目录；服务正常后 IPC 状态会显示「IPC 已连接」。若报 `Error loading wintun.dll DLL: The specified module could not be found`，可将 `internal/visitor/wintun/wintun-amd64.dll`（或 arm64 版）复制为服务目录下的 `wintun.dll` 后重试连接（无需重启服务）；特权服务启动时也会自动从内嵌资源释放该 DLL，并在 LocalSystem 权限下自动安装 WinTUN 驱动。

**内嵌 TLS 证书**：`build/cli.sh`、`build/gui.ps1`、`build/verify.sh` 在编译前自动运行 `go run ./build/gencert`，首次生成一对 CA 与 CA 签名的服务端证书（写入 `tunnel-client/internal/transport/certs/ca.crt` 与 `tunnel-server/certs/`），后续构建复用同一套证书以保证客户端与服务端匹配（需要轮换时执行 `go run ./build/gencert -force` 并同步重新构建服务端与客户端）。CA 通过 `//go:embed` 打包进所有客户端二进制，`transport.ClientTLSConfig` 校验证书链但不校验主机名，因此客户端只需填写服务端地址，无需 `ca_file` 或 `insecure_skip_verify`；服务端默认内嵌同一套证书（可用 `TUNNEL_PUBLIC_HOST` 增加 SAN）。

一键构建与校验（输出到 `tunnel-client/dist/`）：

```bash
bash build/cli.sh       # 8 个 CLI 交叉编译产物
pwsh build/gui.ps1      # Windows 桌面 GUI（TunnelFly.exe）
bash build/verify.sh    # Go/vet/test、Wails bindings、前端构建、交叉编译全量校验
(cd tests && GOWORK=off go test ./...)  # 跨模块端到端测试
```

GitHub Actions 工作流位于仓库根目录 `.github/workflows/build.yml`，触发 `push tags v*` / `PR` / `workflow_dispatch`，发布时生成各平台归档与 `checksums.txt`。更详细的主机代理方案见 `docs/05-访问端主机流量代理技术方案.md`。
