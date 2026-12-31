# 07-被控端主机ID与Token配对模型设计

> 前置文档：`03-总体架构设计.md`、`04-详细设计与协议规范.md`、`06-客户端文件传输业务与技术设计.md`
> 本文定义被控端「免账号登录 + 自动生成主机ID + 配置Token」的身份模型、服务端登记与鉴权规则、管理端 Token 查看能力，以及访问端「主机ID + Token」配对方式。

## 一、背景与问题

旧模型存在三个痛点：

1. **被控端配置繁琐**：`agent.yaml` / 桌面端必须填写服务端登录用户名、密码和自设配对 Token，无人值守的被控端升级、换密都要同步改配置。
2. **Token 重复冲突**：`tokens.secret_hash` 全局唯一，Token 先到先得；两台被控端使用同一个 Token 时，后上线的一台会被直接拒绝，无法用同一 Token 区分不同主机。
3. **管理端看不到 Token**：服务端只保存 `HMAC(pepper, token)`，管理端只能看到 Token 编号（`#id`），无法把 Token 交给访问端使用。

## 二、设计目标

1. **管理端可查看被控端 Token**：在「客户端 / 被控端」列表展示主机ID，并可查看、复制该被控端登记时上报的 Token；查看动作受角色限制并写入审计。
2. **被控端零账号配置**：被控端无需用户名/密码，只需配置服务端地址与配对 Token（Token 未配置时启动报错）；首次启动自动生成主机ID并持久化在本机（启动时打印到控制台日志），随后上报主机ID + Token 登记。
3. **以（主机ID + Token）唯一标识被控端**：Token 按主机隔离，不同主机使用相同 Token 不再冲突，彻底解决 Token 重复问题。
4. **访问端输入主机ID + Token 访问被控端**：访问端在目标被控端中填写主机ID与 Token，服务端按主机ID定位被控端并校验 Token。

## 三、身份标识设计

### 1. 主机ID（host_id）

- 格式：`HOST-XXXX-XXXX-XXXX-XXXX`，`X` 为 16 进制大写字符，共 64 bit 随机熵，由被控端使用加密随机源生成。
- 规范化：服务端与客户端均会去除首尾空白、转大写、允许省略 `HOST-` 前缀与分隔符后重新格式化；最终必须符合上述格式。
- 示例：`HOST-7F3A-9C2B-1D4E-8A60`。

### 2. 配对 Token（token）

- 格式：不限制格式与长度，任意非空字符串均可（首尾空白会被去除，中间空格、符号、Unicode 均保留）；建议使用 `tkn_` + 32 位小写 16 进制字符（16 字节 / 128 bit 随机熵）以保持高熵。由管理员/部署者在配置文件中配置，服务端与 Agent 均不自动生成。
- 校验规则：仅要求非空；未配置（为空或全空白）时，被控端启动直接报错退出，服务端 `agent/login` 返回 2001。
- 配置位置：
  - CLI Agent：`agent.yaml` 的 `client.token`（支持 `${ENV_VAR}` 注入，如通过 systemd `EnvironmentFile` 提供）。
  - Windows 桌面端：`%APPDATA%\TunnelFly\config.json`（在桌面端「被控端 Agent」页填写后保存），Token 经 DPAPI 加密（`token_enc`），主机ID 明文保存；未配置 Token 时启动被控端报错。
- 兼容：`agent.yaml` 可显式指定 `client.host_id`（例如恢复已有身份），此时不读写状态文件。旧配置中的 `auth` 段会被忽略。

### 3. 状态文件格式

CLI Agent 的状态文件（`client.state_file`，默认 systemd `STATE_DIRECTORY` 下的 `agent-state.json`，否则 `os.UserConfigDir()/tunnel-fly/agent-state.json`，权限 `0600`）仅保存自动生成的主机ID，不保存 Token：

```json
{
  "host_id": "HOST-7F3A-9C2B-1D4E-8A60"
}
```

- 文件不存在或缺少 `host_id`：生成主机ID并落盘。
- 文件存在但内容损坏或字段格式非法：返回明确错误，避免静默换身份导致管理端出现重复离线客户端。
- 文件存在且合法：直接复用，重启/重连/服务端重启后主机ID保持不变。
- 启动时 Agent 在控制台日志（CLI 为 stderr / journald，桌面端为实时日志页）打印 `host_id=HOST-...`，便于无人值守部署时直接获取主机ID。

## 四、服务端登记与冲突规则

### 1. 被控端登录（登记）

`POST /api/v1/agent/login`

```json
{
  "host_id": "HOST-7F3A-9C2B-1D4E-8A60",
  "token": "tkn_...",
  "client_name": "kylin-workstation-01",
  "os": "linux",
  "arch": "loong64",
  "version": "0.2.0"
}
```

- 请求不再包含 `username` / `password`。
- 服务端校验主机ID与 Token 格式；按 `clients.host_id` 查找被控端：
  - **首次登记**：创建 `clients` 记录（`host_id` 唯一）与 `tokens` 记录（绑定 `client_id`），`clients.token_id` 指向该 Token。
  - **已登记且 Token 一致**：更新名称、系统、架构、版本、来源 IP、在线状态，返回同一 `client_id`。
  - **已登记但 Token 不一致**：拒绝并返回 `2001`（主机ID已被其他 Token 占用），防止他人用已知主机ID顶替原被控端。
  - **Token 已吊销/过期**：拒绝。
  - **不同主机使用相同 Token 字符串**：各自独立登记成功（见下节）。
- 登记成功后签发 24 小时 JWT（`role=agent`，绑定 `client_id` / `token_id`，`sub=host_id`），用于 `/tunnel/agent` WSS 握手。

### 2. Token 作用域哈希（解决重复问题）

旧模型 `secret_hash = HMAC-SHA256(pepper, token)` 全局唯一。新模型改为：

```
secret_hash = HMAC-SHA256(pepper, host_id + "\x00" + token)
```

- 同一 Token 字符串在不同主机ID下得到不同哈希，互不冲突。
- 同一主机ID下 Token 必须一致，等价于「主机ID 是账号、Token 是该主机的密码」。
- 访问端登录时必须同时提交 `host_id` 与 `token`，服务端用相同公式计算哈希并按 `client_id` 校验绑定关系。

### 3. 数据模型变更

- `clients` 新增 `host_id TEXT`，并建立部分唯一索引：

```sql
CREATE UNIQUE INDEX IF NOT EXISTS idx_clients_host_id ON clients(host_id) WHERE host_id IS NOT NULL;
```

- `tokens` 新增 `secret_enc TEXT`：保存 Token 的 AES-256-GCM 密文，供管理端查看；密钥由服务端 `token_pepper` 经 SHA-256 派生（`"tunnel-fly/token-enc/v1:" + pepper`）。
- 旧数据库启动时自动检测缺失列并 `ALTER TABLE ... ADD COLUMN`，无需重建表；旧客户端行 `host_id` 为空，不参与新配对，可在管理端删除。
- `clients.user_id` / `tokens.owner_user_id` 保持非空约束，新登记的被控端归属服务端首个管理员（仅作为记录所有者，不再代表登录用户）。

## 五、管理端查看 Token

- 接口：`GET /api/v1/clients/{id}/token`，仅 `admin` / `operator` 可调用。
- 返回：

```json
{
  "client_id": 1,
  "name": "kylin-workstation-01",
  "host_id": "HOST-7F3A-9C2B-1D4E-8A60",
  "token": "tkn_0123456789abcdef0123456789abcdef"
}
```

- 行为：
  - 客户端列表 `GET /api/v1/clients` 只增加 `host_id`，**不返回 Token 明文**。
  - 旧版本登记、`secret_enc` 为空的 Token 返回提示，要求升级被控端重新登记。
  - 每次成功查看写入审计日志：`action=view_token`，记录操作者 `user_id` 与 `client_id`。
- 管理端界面：客户端列表新增「主机ID」列与「Token」列；点击「查看 Token」后显示明文并可一键复制，再次点击可隐藏。

## 六、访问端配对流程

`POST /api/v1/visitor/login`

```json
{
  "username": "alice",
  "password": "***",
  "host_id": "HOST-7F3A-9C2B-1D4E-8A60",
  "token": "tkn_0123456789abcdef0123456789abcdef"
}
```

1. 校验访问端用户账号密码（保留用户体系用于访问控制与审计）。
2. 校验主机ID格式；按 `clients.host_id` 定位被控端，不存在则返回 `2001`。
3. 计算 `HMAC(pepper, host_id + "\x00" + token)`，校验 Token 有效、未吊销且绑定到该被控端。
4. 校验被控端在线，否则返回 `2002`。
5. 签发 12 小时访问端 JWT（绑定 `client_id` 与 `token_id`）；后续 WSS、路由下发、文件传输、审计流程不变。

访问端配置（`visitor.yaml` / 桌面端目标列表）在原有账号、Token 基础上增加 `host_id`：

```yaml
auth:
  host_id: "HOST-7F3A-9C2B-1D4E-8A60"
  username: "ops"
  password: "${TUNNEL_PASSWORD}"
  token: "${TUNNEL_TOKEN}"
```

## 七、桌面端交互变更

- **被控端 Agent 页**：
  - 不再要求用户登录；「系统配置」填写服务端地址，本页填写配对 Token 后即可启动并自动上线。
  - 主机ID 首次启动自动生成并保存，页面只读展示并支持复制（启动日志同时打印主机ID）。
  - 配对 Token 需在配置文件 / 本页填写，未配置时启动报错并提示；保存后经 DPAPI 加密写入 `config.json`。
  - 应用启动时若已保存过配置，自动启动被控端；服务端地址变化后自动重启被控端。
- **访问端 Visitor 页**：目标被控端表格新增「主机ID」列，与「配对 Token」一起填写；连接时同时下发给特权服务。Token 输入框提供眼睛图标，点击即可显示/隐藏明文（不限制查看）；缺少主机ID或 Token 的行会标记「待填写主机ID/Token」并禁用连接按钮。
- **系统配置 / 登录页**：服务端地址全局生效；用户登录保留给访问端配对与桌面端会话使用，不再影响被控端上线。

## 八、安全与兼容说明

- Token 需支持管理端查看，因此服务端必须保存可逆密文；使用 `token_pepper` 派生密钥做 AES-GCM 加密，数据库仅泄露密文本身不足以直接还原 Token。查看接口限定 `admin/operator` 并审计，列表接口不返回明文。
- 主机ID 作为标识而非秘密；真正凭据是 Token。主机ID 公开后，没有 Token 仍无法访问被控端。
- 旧版被控端（带 `auth.username/password`）升级后需在配置文件中补充 `client.token`（否则启动报错），首次启动会生成全新主机ID并登记为新客户端；旧客户端记录可在管理端删除。
- 旧版访问端仅填 Token 的配对方式不再可用，需升级并在目标中补充主机ID与 Token。
- **特权服务版本兼容**：Windows 访问端代理运行在独立的 LocalSystem 服务 `TunnelFlyVisitor` 中。升级 GUI 后若仍运行旧版 `tunnel-visitor-svc.exe`，旧服务会忽略 `host_id`，访问端登录服务端会持续返回 `2001`，表现为「一直无法连接到被控端」。IPC `status` 现携带 `auth_version`（当前为 2）与构建版本：GUI 发现 `auth_version` 低于预期时，直接把服务状态标记为不可用并提示「特权服务版本过旧，请点击一键安装服务 / 启动特权服务更新」，同时在点击「连接」时提前拦截，避免无休止重试。重新执行「一键安装服务」会用 GUI 同目录的新服务二进制重新注册并启动服务。
- **服务端诊断日志**：`POST /api/v1/visitor/login` 拒绝时记录 `visitor login rejected reason=invalid_credentials|invalid_host_id|empty_token|host_not_registered|token_mismatch|agent_offline`（含 `host_id`、`username`、`remote_ip`），可直接定位访问端连不上的原因。
- **桌面端「实时日志」诊断**：汇总三类来源——(1) GUI 侧 `[System]` 登录成功/失败、`[Visitor]` 连接下发/前置校验/IPC 错误（去重，避免 3 秒轮询刷屏）；(2) 被控端 Agent 的 `[Agent[...]]` 上线与运行事件；(3) 特权服务 `TunnelFlyVisitor` 通过 IPC `LogSink` 环形缓冲回传的启动、配置下发、登录、握手、断开与重连日志。特权服务在 Windows Service 上下文没有控制台，`os.Stderr` 是无效句柄；日志写入器 `logTee` 先写 IPC 缓冲再忽略 stderr 错误，并同步镜像到 `C:\ProgramData\TunnelFly\visitor-service.log`（上限 1 MiB），避免 `io.MultiWriter` 因 stderr 失败而丢失全部日志。特权服务重装后 `LogSink` 序号归零，GUI 的 `logSeq` 与 `LogSink.Since()` 均会检测游标倒退并重置，立即回放新服务日志，不再出现「重启后一直无日志」。

## 九、测试计划

- 服务端单元/接口测试：
  - 同一 Token 字符串 + 不同主机ID → 两个被控端均登记成功（解决重复 Token）。
  - 同一主机ID + 不同 Token → 拒绝且不产生幽灵客户端。
  - 同一主机ID + 同一 Token 重复登录 → 复用同一 `client_id`，元数据更新。
  - `GET /api/v1/clients/{id}/token`：admin/operator 可查看并返回原始 Token；普通 user 被拒绝；写入 `view_token` 审计。
  - 访问端登录：主机ID + 正确 Token 通过；错误主机ID / 错误 Token / 缺少主机ID 被拒绝；被控端离线返回 `2002`。
  - Token 加密/解密与主机作用域哈希单测。
- 客户端测试：
  - 被控端未配置/非法 Token 启动报错；主机ID 自动生成并仅将 `host_id` 写入状态文件、持久化复用、显式 `client.host_id` 不读写状态文件、损坏文件报错；启动日志包含 `host_id`。
  - 访问端配置校验必须包含 `host_id`。
  - IPC `ipc.Config → visitor.Config → visitor.yaml → LoadConfig` 往返保留 `host_id/username/password/token`。
  - 特权服务认证协议版本兼容：当前版本通过、无 `auth_version` 的旧服务判定为过期并提示重装。
  - 日志链路：`LogSink.Since()` 在游标倒退（服务重启）时完整回放；`nextLogCursor` 在 IPC 失败时保留游标、服务重启时清零；`logTee` 在 stderr 写入失败时仍写入 IPC 缓冲与 `visitor-service.log`。
  - 桌面端配置读写保留主机ID、Token 仍 DPAPI 加密。
- 端到端测试：被控端配置服务端地址 + Token 后自动生成主机ID上线；两台被控端同 Token 不同主机ID同时在线且访问端按主机ID正确配对；文件传输/断线重连/半开链路用例改用主机ID + Token 后全部通过。
