# tunnel-client

TunnelFly 客户端：包含纯 Go 的 Linux/麒麟/Windows CLI 守护进程，以及独立的 Windows Wails3 桌面 GUI 模块（`tunnel-client/desktop`）。负责反向隧道连接、暴露服务/网段声明、流量转发与访问端主机透明代理。

## 一、业务设计

### 1. 两个业务角色

| 角色 | 运行位置 | 职责 | 特权要求 |
|---|---|---|---|
| **被控端 Agent** | 内网主机（Linux CLI / Windows 桌面 GUI） | 每个客户端只运行**一个**被控端 Agent：只需配置服务端地址与配对 token（未配置 token 启动报错），自动生成主机ID（`HOST-XXXX-XXXX-XXXX-XXXX`，启动时打印到控制台日志）并上报服务端，连接 `wss://.../tunnel/agent`，声明可访问网段；接收业务流并拨号本地目标 | **零特权**：无需 root、TUN 或 IP 转发 |
| **访问端 Visitor** | 访问端主机（Linux CLI / Windows 特权服务 + GUI） | 可添加多个**目标被控端**（各自名称 + 主机ID + 配对 token，对应不同的被控端客户端），选择其中一个连接 `wss://.../tunnel/visitor`；创建 TUN 与分流路由，让任意 TCP 应用直接访问被控端内网 IP:port | Linux 需 `CAP_NET_ADMIN` / root；Windows 由 LocalSystem 服务持有 WinTUN |

业务模型：**系统配置**（服务端地址 / CA / TLS 全局生效）→ **用户登录**（仅访问端/管理操作需要；被控端 Agent 无需登录账号）→ **单被控端 Agent**（一个客户端只有一个 Agent，只需配置服务端地址与配对 token，自动生成主机ID 并上报主机ID + token，可访问网段上报到服务端）。两端均通过同一服务端中心路由（Q1=A）通信，访问端输入「主机ID + 配对 token」定位一个被控端客户端；token 哈希按主机ID域分离，因此不同主机可使用相同 token 字符串而不会冲突，同一主机ID换 token 会被拒绝。服务端收到被控端上报的网段后下发到对应访问端（未在管理端配置显式 `token_route_acl` 时，token 默认继承其被控端上报的全部网段；配置显式 ACL 后按 ACL 收窄）。

### 2. 两种工作模式

1. **单服务端口映射**：Agent 在 `agent.yaml` / GUI 中声明 `{协议, 本地 IP:port, 服务名, 期望公网端口}`；服务端分配公网端口，外部连接经服务端 ACL 决策后由 Agent 本地 `net.DialTimeout` 转发。
2. **主机透明代理（网段）**：Agent 声明 `routes`（CIDR + 端口策略）并上报服务端，服务端将有效网段下发给持有同一主机ID + 配对 token 的访问端；访问端通过 TUN + gVisor netstack + 分流路由接管目标网段流量，不改默认网关，断线 fail-closed、退出清理路由、冲突默认拒绝。

### 3. 桌面 GUI 业务功能

Windows 桌面端（`desktop/`）分为五个功能页：
- **系统配置 / 登录**：全局服务端地址与用户登录/退出（访问端连接及管理操作使用）；用户名和密码经 Windows DPAPI 加密保存在本机并回填登录表单；TLS 证书在编译时生成并内嵌，无需配置。配置服务端地址后无需登录，桌面端启动即自动启动本机被控端 Agent，管理端「客户端」页立即显示该客户端在线。
- **被控端 Agent**：直接复用系统配置的服务端地址，无需登录账号；首次启动自动生成主机ID（启动时打印到控制台日志）并只读展示、可复制给访问端；配对 Token 需在配置文件 / 本页填写（经 DPAPI 加密保存），未配置时启动报错；仅需配置名称与可访问网段，启动时上报主机ID + token 登记，同步校验握手并展示失败原因（如主机ID已被其他 token 占用），支持启动/停止；旧多被控端配置首次启动自动取第一端迁移。
- **访问端 Visitor**：复用系统配置的服务端地址与登录会话，添加多个目标被控端（各自名称 + 主机ID + 配对 token，代表不同的远端被控端客户端），点击「连接」切换当前目标；特权服务通过命名管道 IPC 上报运行状态与服务端下发的有效网段；「特权服务状态」卡片可查看 IPC 状态、停止特权服务（UAC 提权执行 `sc.exe stop TunnelFlyVisitor`，停止前先通过 IPC 优雅停止代理并释放 WinTUN 适配器与分流路由）、重新启动/安装服务及清理残留路由。
- **文件传输**：选择本机单个文件后点击「传输」，文件经现有 WSS + yamux 加密隧道发送到当前连接的目标被控端，实时展示进度并支持取消；被控端校验 SHA-256 后原子落盘到其「文件接收目录」（Windows 桌面端可在被控端页配置，留空默认 `%USERPROFILE%\Downloads\TunnelFly`），同名文件自动追加 `(1)`、`(2)` 而不覆盖。协议与安全设计见 `docs/06-客户端文件传输业务与技术设计.md`。
- **实时日志**：汇总系统登录、被控端 Agent、访问端下发与特权服务（启动、登录、握手、断开/重连）事件。特权服务日志经 IPC 环形缓冲回传，并同步镜像到 `C:\ProgramData\TunnelFly\visitor-service.log`（上限 1 MiB），便于 GUI 未连接时排障；特权服务重装后日志游标自动重置，不会漏掉新服务的启动日志。GUI 会比对特权服务的构建版本与认证协议版本，发现运行中的服务二进制过旧时在实时日志中提示并自动发起一次提权更新（UAC 确认；取消后可手动「一键安装服务」），更新完成后重置游标回放新服务的启动与连接日志。另含托盘常驻与最小化运行、GitHub Releases 检查更新与自动更新。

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
cp agent.yaml.example agent.yaml   # 填写 server.address、client.token（必填，未配置启动报错），以及 routes（可访问网段）；host_id 自动生成
# 或由二进制直接输出配置样例：tunnel-agent sample-config > agent.yaml（-o 文件路径写入文件，已存在需加 -force 覆盖）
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

一个客户端只运行一个被控端 Agent。`agent.yaml` 需配置 `server.address` 与 `client.token`（未配置 token 启动报错）：首次启动自动生成主机ID并持久化到状态文件（默认 `$STATE_DIRECTORY/agent-state.json`，否则 `~/.config/tunnel-fly/agent-state.json`，权限 0600，仅保存 `host_id`），启动时打印到控制台日志；也可用 `client.host_id` 显式指定主机ID（此时不读写状态文件）；`routes` 可选（上报到服务端后下发到访问端），`services` 为可选的单服务端口映射。旧的多端 `ends:` 配置不再使用；桌面端首次启动时会自动取旧配置中的第一个被控端迁移。

**Windows 访问端特权服务**：GUI 通过命名管道 `\\.\pipe\tunnel-fly-visitor` 控制 LocalSystem 服务 `TunnelFlyVisitor`。若启动代理报 `open visitor service pipe ... The system cannot find the file specified`，说明该服务未安装或未运行；在「访问端」页面点击「一键安装服务」（触发 UAC），或以管理员身份执行页面显示的 `sc.exe create/start` 命令。需要停止特权服务时，在「特权服务状态」卡片点击「停止特权服务」（触发 UAC 执行 `sc.exe stop TunnelFlyVisitor`）：GUI 会先通过 IPC 停止当前访问端代理，服务停止流程随即释放 WinTUN 适配器并清理分流路由；停止后状态显示「服务已停止」，可点击「启动特权服务」重新安装并启动。请确保 `tunnel-visitor-svc.exe`、`TunnelFly.exe` 与 `wintun.dll`（官方 WireGuard WinTUN 0.14.1，与系统架构匹配）位于同一目录；服务正常后 IPC 状态会显示「IPC 已连接」。**升级注意**：访问端代理运行在已安装的 LocalSystem 服务中，仅替换 GUI 不会替换正在运行的服务进程；旧版服务不认识「主机ID + 配对 Token」认证，会让访问端一直登录失败（服务端日志 `visitor login rejected reason=invalid_host_id` 或 `token_mismatch`）。GUI 会检测服务的认证协议版本（IPC `status.auth_version`），版本过旧时直接提示并引导点击「一键安装服务 / 启动特权服务」用新二进制重装服务；也可手动执行页面显示的命令或重启 `TunnelFlyVisitor` 服务。若报 `Error loading wintun.dll DLL: The specified module could not be found`，可将 `internal/visitor/wintun/wintun-amd64.dll`（或 arm64 版）复制为服务目录下的 `wintun.dll` 后重试连接（无需重启服务）；特权服务启动时也会自动从内嵌资源释放该 DLL，并在 LocalSystem 权限下自动安装 WinTUN 驱动。

**WinTUN DLL 的源码与打包关系**：`internal/visitor/wintun/wintun-amd64.dll`、`wintun-arm64.dll`（官方 WireGuard WinTUN 0.14.1 签名版及 LICENSE）随源码纳入版本控制，并通过 `//go:embed` 内嵌到 Windows 特权服务中（缺失时自动释放到服务 exe 目录）；`dist/` 属于被 `.gitignore` 忽略的构建产物，其中的 `wintun.dll` 由 `build/cli.sh` / `build/gui.ps1` / `desktop/build-desktop.bat` 自动从上述源码目录复制生成，**不需要也不应该提交 `dist/wintun.dll`**。CI 发布时会将 `wintun.dll` 与 `TunnelFly.exe`、`tunnel-visitor-svc.exe` 一起打包进 `TunnelFly.zip` 及服务压缩包。

**内嵌 TLS 证书**：`build/cli.sh`、`build/gui.ps1`、`build/verify.sh` 在编译前自动运行 `go run ./build/gencert`，首次生成一对 CA 与 CA 签名的服务端证书（写入 `tunnel-client/internal/transport/certs/ca.crt` 与 `tunnel-server/certs/`），后续构建复用同一套证书以保证客户端与服务端匹配（需要轮换时执行 `go run ./build/gencert -force` 并同步重新构建服务端与客户端）。CA 通过 `//go:embed` 打包进所有客户端二进制，`transport.ClientTLSConfig` 校验证书链但不校验主机名，因此客户端只需填写服务端地址，无需 `ca_file` 或 `insecure_skip_verify`；服务端默认内嵌同一套证书（可用 `TUNNEL_PUBLIC_HOST` 增加 SAN）。

一键构建与校验（输出到 `tunnel-client/dist/`）：

```bash
bash build/agent.sh     # 交叉编译被控端 Agent（默认 8 个平台目标）并生成各系统安装包到 dist/packages/
bash build/cli.sh       # CLI 交叉编译产物（agent + visitor + Windows 特权服务）+ Agent 安装包
pwsh build/gui.ps1      # Windows 桌面 GUI（TunnelFly.exe）+ 访问端特权服务 + WinTUN；若已安装 NSIS 同时产出安装程序
pwsh build/installer.ps1 # 仅重新打包 Windows 安装程序（读取 dist/ 下已有产物）
bash build/verify.sh    # Go/vet/test、Wails bindings、前端构建、交叉编译全量校验
(cd tests && GOWORK=off go test ./...)  # 跨模块端到端测试
```

**Windows 安装程序（NSIS）**：`build/gui.ps1` 末尾会调用 `build/installer.ps1`，把 `dist/` 中的 `TunnelFly.exe`、`tunnel-visitor-svc.exe`、`wintun.dll` 打包为 `tunnel-client/dist/TunnelFly-setup-windows-amd64.exe`（需安装 NSIS 3 并确保 `makensis` 在 PATH 中；未安装时自动跳过，设置 `TF_NO_INSTALLER=1` 可显式跳过）。安装程序为 per-machine（需要管理员权限），默认安装到 `C:\Program Files\TunnelFly`，创建开始菜单与桌面快捷方式并写入「应用和卸载」；安装时会给当前用户授予安装目录的修改权限，便于 GUI 原地更新；安装前会自动结束正在运行的 `TunnelFly.exe` 并停止 `TunnelFlyVisitor` 服务以释放被占用的 exe / dll。访问端特权服务仍需在 GUI 中点击「一键安装服务」注册（安装程序不主动注册 LocalSystem 服务）；卸载时会先停止并删除 `TunnelFlyVisitor` 服务与安装目录，`%APPDATA%\TunnelFly` 与 `%ProgramData%\TunnelFly` 中的配置会保留。

GitHub Actions 工作流位于仓库根目录 `.github/workflows/build.yml`，触发 `push tags v*` / `PR` / `workflow_dispatch`，发布时生成各平台归档与 `checksums.txt`。更详细的主机代理方案见 `docs/05-访问端主机流量代理技术方案.md`。

## 四、被控端 Agent 交叉编译

被控端 Agent（`cmd/tunnel-agent`）是零特权纯 Go 程序，不依赖 TUN、CGO 或目标平台的系统库：只要在构建命令中设置 `CGO_ENABLED=0` 与 `GOWORK=off`，即可在任意平台（Linux / 麒麟 / macOS / Windows Git Bash 或 PowerShell）交叉编译出所有目标平台的单个静态二进制，无需安装目标平台工具链或 gcc。

### 1. 一键编译脚本

Linux / 麒麟 / macOS / Windows Git Bash：

```bash
cd tunnel-client
bash build/agent.sh                          # 默认编译全部 8 个目标到 dist/
bash build/agent.sh linux/amd64              # 只编译指定目标（可传多个，空格分隔）
bash build/agent.sh linux/amd64 windows/amd64
VERSION=v1.2.3 bash build/agent.sh           # 注入版本号（-X tunnel-client/internal/agent.agentVersion）
OUT_DIR=/tmp/agent-out bash build/agent.sh   # 自定义输出目录
NO_PACKAGE=1 bash build/agent.sh             # 只编译二进制，跳过安装包
```

Windows PowerShell（脚本仅含 ASCII 字符，兼容 Windows PowerShell 5.1）：

```powershell
cd tunnel-client
.\build\agent.ps1                                    # 默认编译全部 8 个目标到 dist\
.\build\agent.ps1 -Targets linux/amd64               # 只编译指定目标
.\build\agent.ps1 -Targets linux/amd64,windows/amd64
$env:VERSION="v1.2.3"; .\build\agent.ps1              # 注入版本号
.\build\agent.ps1 -OutDir out                         # 自定义输出目录
.\build\agent.ps1 -NoPackage                          # 只编译二进制，跳过安装包
```

两个脚本行为一致：先执行 `go run ./build/gencert` 确保内嵌 CA 证书存在（已有则复用，不覆盖；轮换用 `-force`），再以 `CGO_ENABLED=0`、`GOWORK=off`、`-trimpath -ldflags "-s -w -X ..."` 编译，产物统一命名为 `dist/tunnel-agent-<os>-<arch>[.exe]`；随后为每个已构建目标生成对应系统的安装包到 `dist/packages/`（见下文「4. 安装包」）。

### 2. 默认目标与产物

| 目标（GOOS/GOARCH） | 产物 | 典型部署场景 |
|---|---|---|
| `linux/amd64` | `tunnel-agent-linux-amd64` | x86_64 服务器 / PC（Kylin、Ubuntu、CentOS 等） |
| `linux/arm64` | `tunnel-agent-linux-arm64` | ARM64 服务器（鲲鹏、飞腾、Ampere 等） |
| `linux/loong64` | `tunnel-agent-linux-loong64` | 龙芯（LoongArch64）/ 麒麟 |
| `linux/386` | `tunnel-agent-linux-386` | 32 位 x86 旧设备 |
| `windows/amd64` | `tunnel-agent-windows-amd64.exe` | Windows x64 命令行被控端 |
| `windows/arm64` | `tunnel-agent-windows-arm64.exe` | Windows on ARM |
| `darwin/amd64` | `tunnel-agent-darwin-amd64` | macOS Intel（本地联调） |
| `darwin/arm64` | `tunnel-agent-darwin-arm64` | macOS Apple Silicon（本地联调） |

### 3. 手动交叉编译

不使用脚本时，直接指定 `GOOS` / `GOARCH` 即可（以龙芯 `linux/loong64` 为例）：

```bash
cd tunnel-client
GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=loong64 \
  go build -trimpath -ldflags "-s -w -X tunnel-client/internal/agent.agentVersion=v1.2.3" \
  -o dist/tunnel-agent-linux-loong64 ./cmd/tunnel-agent
```

其他目标只需替换 `GOOS` / `GOARCH`（Windows 产物自行加 `.exe` 后缀）。注意：

- 必须设置 `CGO_ENABLED=0`（静态纯 Go，避免交叉编译时需要目标平台 gcc）与 `GOWORK=off`（独立 module，不依赖工作区）。
- 首次编译前如仓库内尚无内嵌证书，先执行 `go run ./build/gencert`（一键脚本已自动包含该步骤）。
- 版本号通过 `-X tunnel-client/internal/agent.agentVersion=<版本>` 注入，会随 `agent/login` 上报并在管理端客户端信息中展示；不注入时为默认值 `0.2.0`。
- Agent 运行仅需单个二进制 + `agent.yaml`（`server.address` 与必填的 `client.token`，未配置 token 启动报错）；主机ID 首次启动自动生成并打印在启动日志中，无需额外资源文件。
- 若需同时编译访问端 CLI（`tunnel-visitor`）与 Windows 特权服务（`tunnel-visitor-svc`），使用 `bash build/cli.sh` 或 `bash build/verify.sh`。

### 4. 安装包（deb / rpm / tar.gz / zip）

`agent.sh` / `agent.ps1` 在编译每个目标后会自动调用 `build/agentpkg`（独立 Go 模块，纯 Go 打包，无需目标平台工具链）在 `dist/packages/` 生成对应系统的安装包；`build/cli.sh` 也会为它构建的 Agent 目标生成同样的安装包。也可单独为某个已有二进制打包：

```bash
bash build/package-agent.sh linux amd64 dist/tunnel-agent-linux-amd64
# 可选环境变量：VERSION=v1.2.3、SOURCE_DATE_EPOCH=<unix>（可复现构建）
```

| 目标 | 安装包 | 适用系统 |
|---|---|---|
| `linux/amd64` / `arm64` / `loong64` / `386` | `tunnel-agent_<版本>_<arch>.deb` | Debian / Ubuntu / 统信 UOS / 银河麒麟（桌面）等 dpkg 系 |
| 同上 | `tunnel-agent-<版本>-<release>.<arch>.rpm` | RHEL / CentOS / openEuler / Anolis / 银河麒麟（服务器）等 rpm 系 |
| 同上 | `tunnel-agent-<版本>-linux-<arch>.tar.gz` | 任意带 systemd 的 Linux（通用安装包） |
| `windows/amd64` / `arm64` | `tunnel-agent-<版本>-windows-<arch>.zip` | Windows 命令行被控端 |
| `darwin/amd64` / `arm64` | `tunnel-agent-<版本>-darwin-<arch>.tar.gz` | macOS 命令行被控端 |

Linux 安装包（deb / rpm / tar.gz）内容与安装位置一致：

| 文件 | 路径 | 权限 / 属主 |
|---|---|---|
| 二进制 | `/usr/local/bin/tunnel-agent` | `0755 root:root` |
| 配置文件 | `/etc/tunnel-fly/agent.yaml` | `0640 root:tunnel-fly`（`token: "${TUNNEL_TOKEN}"`） |
| 环境变量文件 | `/etc/tunnel-fly/agent.env` | `0600 root:root`（填写 `TUNNEL_TOKEN`） |
| systemd 单元 | `/usr/lib/systemd/system/tunnel-agent.service` | `0644 root:root` |
| 通用 tar.gz 额外包含 | `install.sh`、`README.md` | — |

安装脚本 / maintainer 脚本会自动：创建 `tunnel-fly` 系统用户与组，创建 `/var/lib/tunnel-fly`（0700）、`/var/lib/tunnel-fly/received`（0750）、`/var/log/tunnel-fly`（0755），执行 `systemctl daemon-reload`；升级时保留已有 `/etc/tunnel-fly/agent.yaml` 与 `agent.env` 并重启正在运行的服务；首次安装时若已配置真实配对 Token 则自动 `enable --now`，否则只提示配置命令（避免未配置 Token 时反复崩溃重启）。

```bash
# Debian / Ubuntu / UOS / 麒麟桌面
sudo dpkg -i tunnel-agent_<版本>_amd64.deb
# 若提示缺少依赖：sudo apt-get -f install

# RHEL / CentOS / openEuler / Anolis / 麒麟服务器
sudo rpm -ivh tunnel-agent-<版本>-1.x86_64.rpm      # 升级：sudo rpm -Uvh ...

# 通用 Linux 安装包
tar -xzf tunnel-agent-<版本>-linux-amd64.tar.gz
cd tunnel-agent-<版本>-linux-amd64
sudo sh install.sh                                   # 卸载：sudo sh install.sh uninstall [--purge]

# 配置并启动（三种安装方式一致）
sudo vi /etc/tunnel-fly/agent.yaml                   # 修改 server.address 与可访问网段 routes
sudo vi /etc/tunnel-fly/agent.env                    # 设置 TUNNEL_TOKEN=<配对 Token>
sudo systemctl enable --now tunnel-agent
```

卸载：`sudo apt remove tunnel-agent` / `sudo rpm -e tunnel-agent`（`dpkg --purge tunnel-agent` 会同时清理 `/var/lib/tunnel-fly`、`/var/log/tunnel-fly` 与 `tunnel-fly` 用户）。Windows / macOS 安装包为便携压缩包，解压后按包内 `README.txt` 填写 `agent.yaml` 并执行 `tunnel-agent -config agent.yaml`。

## 五、Linux / 麒麟 被控端 Agent systemd 服务部署

被控端 Agent **零特权**：无需 root、TUN 设备、IP 转发或额外 Linux capability，只需能够出站连接服务端 `wss://...:443` 并拨号声明的内网目标。推荐以专用非特权用户 + systemd 服务常驻运行，断线后自动重连。使用「四.4」生成的 deb / rpm / tar.gz 安装包可自动完成下述二进制、配置、用户与 systemd 单元部署；以下为手工部署步骤。

### 1. 安装二进制

```bash
# 在仓库根目录构建（或在 CI/发布产物中下载对应架构的 tunnel-agent-linux-<arch>）
bash tunnel-client/build/agent.sh linux/amd64        # 仅编译被控端 Agent；全平台见「四、被控端 Agent 交叉编译」
# 或一次编译全部 CLI：bash tunnel-client/build/cli.sh
sudo install -m 0755 tunnel-client/dist/tunnel-agent-linux-amd64 /usr/local/bin/tunnel-agent
# arm64 / loong64 请选择 tunnel-agent-linux-arm64 / tunnel-agent-linux-loong64
```

### 2. 创建专用用户与配置目录

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin tunnel-fly
sudo mkdir -p /etc/tunnel-fly
sudo chown root:tunnel-fly /etc/tunnel-fly
sudo chmod 0750 /etc/tunnel-fly
```

编辑 `/etc/tunnel-fly/agent.yaml`（配置服务端地址与 `client.token`，未配置 token 启动报错；主机ID自动生成并保存到 systemd `StateDirectory` 下的 `agent-state.json`，启动时打印到日志）：

```yaml
server:
  address: "wss://tunnel.example.com:443"
client:
  name: "kylin-workstation-01"
  token: "${TUNNEL_TOKEN}"     # 必填：配对 token（未配置时启动报错）
  heartbeat_interval: 15s
  reconnect_min: 1s
  reconnect_max: 30s
routes:
  - name: "office-lan"
    cidr: "192.168.1.0/24"
    port_policy: allow
    ports: "22,80,443,8080,3389"
    enabled: true
file_transfer:
  enabled: true
  receive_dir: "/var/lib/tunnel-fly/received"   # 需对运行 Agent 的用户可写
  max_file_size: 4294967296                     # 默认 4 GiB
```

被控端不再需要账号密码：配对 token 通过环境变量注入（写入仅 root 可读的 `/etc/tunnel-fly/agent.env`，`${TUNNEL_TOKEN}` 由 Agent 启动时展开）；主机ID首次启动时自动生成并保存到 `/var/lib/tunnel-fly/agent-state.json`（由 systemd `StateDirectory=tunnel-fly` 提供，权限 0700 目录 / 0600 文件），并打印在启动日志中（`journalctl -u tunnel-agent` 可见 `host_id=...`）。管理端「客户端」页也可查看该主机的主机ID与配对 token，交给访问端使用即可：

```bash
sudo tee /etc/tunnel-fly/agent.env >/dev/null <<'EOF'
TUNNEL_TOKEN=tkn_replace_with_a_random_secret
EOF
sudo chown root:root /etc/tunnel-fly/agent.env
sudo chmod 0600 /etc/tunnel-fly/agent.env
sudo chown root:tunnel-fly /etc/tunnel-fly/agent.yaml
sudo chmod 0640 /etc/tunnel-fly/agent.yaml
```

### 3. 创建 systemd 单元

`/etc/systemd/system/tunnel-agent.service`：

```ini
[Unit]
Description=TunnelFly Controlled-End Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=tunnel-fly
Group=tunnel-fly
StateDirectory=tunnel-fly
StateDirectoryMode=0700
LogsDirectory=tunnel-fly
LogsDirectoryMode=0755
EnvironmentFile=-/etc/tunnel-fly/agent.env
ExecStart=/usr/local/bin/tunnel-agent -config /etc/tunnel-fly/agent.yaml
Restart=always
RestartSec=2
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
```

### 4. 启动与运维

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now tunnel-agent
sudo systemctl status tunnel-agent
journalctl -u tunnel-agent -f          # 查看连接、断开、自动重连与业务流日志
tail -f /var/log/tunnel-fly/agent.log  # 查看 logging.file 指定的日志文件（目录不可写时日志会回退到 journald/stderr）
sudo systemctl restart tunnel-agent    # 修改 agent.yaml / agent.env 后重启
sudo systemctl stop tunnel-agent
```

说明：

- Agent 默认从 `/etc/tunnel-fly/agent.yaml` 读取配置，也可通过 `-config <路径>` 指定；连接、断开与自动重连日志同时输出到 stderr（由 journald 收集）和 `logging.file` 指定的文件（如 `/var/log/tunnel-fly/agent.log`，目录会自动创建；运行用户需对该目录可写，systemd 单元中的 `LogsDirectory=tunnel-fly` 会自动创建并授权）。`logging.level` 支持 `debug` / `info` / `warn` / `error`，默认 `info`；日志文件无法打开时自动回退为仅输出 stderr 并在日志中告警，不会阻止 Agent 启动。访问端 `tunnel-visitor` 同样支持 `logging.level` 与 `logging.file`。若沿用旧版 systemd 单元（未含 `LogsDirectory=tunnel-fly`）或手动启动，请先执行 `sudo mkdir -p /var/log/tunnel-fly && sudo chown tunnel-fly:tunnel-fly /var/log/tunnel-fly`（访问端以 root 运行可直接创建目录）。
- 主机ID自动持久化在状态文件（`$STATE_DIRECTORY/agent-state.json`，未设置时 `~/.config/tunnel-fly/agent-state.json`），重装/重启保持不变；如需重新生成，停止服务后删除该文件即可。配对 token 来自配置文件 `client.token`（或环境变量注入），未配置时启动直接报错退出。
- 网络中断或服务端重启时 Agent 会按 `reconnect_min`→`reconnect_max` 自动重连；已建立连接断开会立即重置退避，无需手工重启服务。
- 服务端证书链由客户端内嵌 CA 校验，Agent 不需要额外配置 `ca_file`；若使用私有 CA 签名证书，可在 `server` 下增加 `ca_file: /etc/tunnel-fly/ca.crt`。
- 只有**访问端 Visitor** 才需要 `CAP_NET_ADMIN` / root 创建 TUN 与分流路由，被控端 Agent 无需任何特权。

### 5. 常见启动失败排查

- `code=exited, status=217/USER`：systemd 找不到单元里 `User=` / `Group=` 指定的账号（`Failed to determine user credentials`），二进制还没开始执行。检查 `systemctl cat tunnel-agent | grep -E 'User|Group'` 与 `id tunnel-fly`，补建账号后重启即可：

  ```bash
  sudo groupadd --system tunnel-fly
  sudo useradd --system --no-create-home --shell /usr/sbin/nologin -g tunnel-fly tunnel-fly
  # 目录归属：配置目录给 root:tunnel-fly，状态/日志/文件接收目录给 tunnel-fly
  sudo chown root:tunnel-fly /etc/tunnel-fly && sudo chmod 0750 /etc/tunnel-fly
  sudo chown -R tunnel-fly:tunnel-fly /var/lib/tunnel-fly /var/log/tunnel-fly
  sudo systemctl daemon-reload && sudo systemctl restart tunnel-agent
  ```

  若确认单元里写的用户名与已建账号不一致，按 `id <账号>` 的实际名称修改 `User=` / `Group=`；不需要降权时也可以直接删除这两行（以 root 运行），但需自行保证日志与接收目录可写。
- `code=exited, status=203/EXEC`：`ExecStart` 路径不存在或没有执行权限，核对二进制路径与 `chmod 0755`。
- `code=exited, status=200/CHDIR` / `226/NAMESPACE`：通常是 `StateDirectory`、`ProtectSystem` 等沙箱选项与自定义路径冲突，确认单元中的目录都允许写入。
