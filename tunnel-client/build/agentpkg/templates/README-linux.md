# TunnelFly 被控端 Agent（Linux 通用安装包）

本目录为 `tunnel-agent` 的通用 Linux 安装包（含 systemd 服务单元与配置文件），适用于带 systemd 的
Linux 发行版（Ubuntu / Debian / 统信 UOS / 银河麒麟 / openKylin / CentOS / RHEL / openEuler / Anolis 等）。
Debian 系与 RPM 系也可直接使用对应的 `.deb` / `.rpm` 安装包。

## 文件说明

| 文件 | 安装位置 | 说明 |
|---|---|---|
| `tunnel-agent` | `/usr/local/bin/tunnel-agent` | 被控端 Agent 二进制（静态、零特权） |
| `agent.yaml` | `/etc/tunnel-fly/agent.yaml` | 配置文件模板（`token: "${TUNNEL_TOKEN}"`） |
| `agent.env.example` | `/etc/tunnel-fly/agent.env` | 环境变量模板（权限 0600，填写 `TUNNEL_TOKEN`） |
| `tunnel-agent.service` | `/usr/lib/systemd/system/tunnel-agent.service` | systemd 单元 |
| `install.sh` | — | 安装 / 卸载脚本 |

## 安装

```bash
sudo sh install.sh
```

脚本会：创建系统用户 `tunnel-fly`，安装二进制、配置与 systemd 单元，创建 `/var/lib/tunnel-fly`、
`/var/lib/tunnel-fly/received`、`/var/log/tunnel-fly` 目录，并执行 `systemctl daemon-reload`。
已存在的 `/etc/tunnel-fly/agent.yaml` 与 `/etc/tunnel-fly/agent.env` 不会被覆盖。

## 配置并启动

```bash
# 1) 修改服务端地址（以及可访问网段 routes 等）
sudo vi /etc/tunnel-fly/agent.yaml

# 2) 填写配对 Token（与管理端「客户端」页查看的 Token 一致）
sudo vi /etc/tunnel-fly/agent.env      # 取消 #TUNNEL_TOKEN=... 注释并替换为真实 Token

# 3) 启用并启动服务（若安装时已配置 Token，install.sh 会自动启用并启动）
sudo systemctl enable --now tunnel-agent
sudo systemctl status tunnel-agent
journalctl -u tunnel-agent -f          # 查看 host_id 与连接/重连日志
```

## 升级与卸载

```bash
# 升级：解压新版本安装包后再次执行 install.sh（保留已有配置）
sudo sh install.sh

# 卸载（保留 /etc/tunnel-fly 与 /var/lib/tunnel-fly）
sudo sh install.sh uninstall

# 彻底卸载（同时删除配置、状态、日志与 tunnel-fly 系统用户）
sudo sh install.sh uninstall --purge
```

## 常用运维命令

```bash
sudo systemctl restart tunnel-agent    # 修改配置后重启
sudo systemctl stop tunnel-agent
tail -f /var/log/tunnel-fly/agent.log  # logging.file 指定的日志文件
```
