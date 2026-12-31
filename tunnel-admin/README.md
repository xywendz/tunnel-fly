# tunnel-admin

TunnelFly Web 管理控制台：独立 React + TypeScript + Vite SPA，由 nginx 托管并同源反向代理 `/api` 与 `/tunnel` 到 `tunnel-server`，也可通过 `VITE_API_BASE` / CORS 跨域访问后端。

## 一、业务设计

### 1. 登录与会话

- 登录接口 `POST /api/v1/auth/login`，使用用户名 + 密码换取 12 小时 JWT 与 `role`；前端将 `tf_admin_token` / `tf_admin_role` 存入 `localStorage`，业务请求统一携带 `Authorization: Bearer <JWT>`。
- 收到 `1001`（认证失败/过期）时清除本地会话并派发 `tf:session-expired` 事件，React 立即回到登录页并提示「登录已过期，请重新登录」，避免继续发送无 token 的请求。
- 登录失败不会误清已有会话；网络异常与服务端错误以 toast / 表单错误提示。

### 2. 页面与角色权限

| 页面 | 功能 | 只读用户（`user`） | 管理角色（`admin` / `operator`） |
|---|---|---|---|
| 总览 Dashboard | 在线被控端/访问端数、活跃流、客户端总数、快速入门 | 查看 | 查看 |
| 客户端 Clients | 「被控端」列表（在线状态、最近上线、来源 IP、暴露服务与网段路由）；「访问端」在线会话列表（访问用户、目标被控端、Token、接入方式、来源 IP、连接时间、活跃连接） | 查看 | 可强制下线、删除被控端，或断开访问端会话 |
| 用户管理 Users | 用户列表/搜索、编辑角色与状态（弹窗）、重置密码（弹窗，含二次确认）、新建/删除用户 | 查看 | 可全部操作 |
| 审计日志 Audit | 连接/拒绝/流量审计记录（可调条数） | 查看 | 查看 |
| 系统设置 Settings | 服务端设置项读写 | 查看 | 可保存设置 |

服务端 `s.admin` 中间件与前端 `isAdmin()` 均将 `admin` 与 `operator` 视为管理角色；`user` 仅能调用 `s.auth` 只读接口。密码在服务端由 Argon2id 保护，配对 token 由被控端在配置文件中配置并上报，服务端保存主机域分离哈希与可逆密文（仅 admin/operator 可查看，记审计）。

## 二、架构设计

```
tunnel-admin/
├── src/
│   ├── main.tsx / App.tsx     # 应用入口、登录态、导航、全局 toast、会话过期事件监听
│   ├── api.ts                 # Envelope 类型、JWT 存储、fetch 封装、全部 REST API 定义
│   ├── pages/                 # Dashboard / Clients（被控端 + 访问端）/ Users / Audit / Settings
│   └── styles.css             # 全局样式
├── index.html / vite.config.ts / tsconfig.json
├── nginx.conf                 # nginx:80，/api 与 /tunnel 反代 https://tunnel-server:8443
├── Dockerfile                 # node:22-alpine 构建 → nginx:1.27-alpine 托管
└── dist/                      # 构建产物（提交到仓库，供 go:embed 直接使用）
```

- **前后端分离**：默认 `VITE_API_BASE=""`，浏览器请求同源 `/api/...`，由 nginx 反向代理到 `tunnel-server`；本地开发通过 Vite `server.proxy` 代理到 `VITE_DEV_API_TARGET`（默认 `https://127.0.0.1:8443`）。
- **统一响应格式**：后端返回 `{code, message, data}`，`code === 0` 为成功；`api.ts` 负责解包、错误码处理与会话过期清理。
- **静态托管可选**：`tunnel-server` 也支持 `web_dir` 直接托管 `dist/`，适合单进程本地运行。

## 三、快速开始

```bash
cp .env.example .env.dev       # 可选：配置 VITE_API_BASE / VITE_DEV_API_TARGET
npm ci --no-audit --no-fund
npm run dev                    # 本地开发，默认 http://127.0.0.1:5173

npm run build                  # tsc --noEmit && vite build，输出 dist/
```

Docker 部署（在仓库根目录）：

```bash
docker compose up -d --build   # tunnel-admin 暴露宿主机 8080，同源反代 tunnel-server:8443
```

首次使用请用 `tunnel-server/config.yml` 中的 `admin_user` / `admin_password` 登录，然后在「用户管理」创建 `operator` / `user` 账号。被控端 Agent 只需配置服务端地址与配对 token（未配置 token 启动报错），首次启动自动生成主机ID并上报；管理端「客户端」页展示主机ID，并可点击「查看 Token」（admin/operator 权限，查看记审计）复制后交给访问端使用。
