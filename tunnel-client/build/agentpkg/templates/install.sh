#!/bin/sh
# TunnelFly 被控端 Agent 通用 Linux 安装脚本（systemd）
# 用法：
#   sudo sh install.sh                     # 安装 / 升级（保留已有配置）
#   sudo sh install.sh uninstall           # 卸载（保留配置与状态目录）
#   sudo sh install.sh uninstall --purge   # 彻底卸载（删除配置、状态、日志与系统用户）
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN_PATH=/usr/local/bin/tunnel-agent
CONF_DIR=/etc/tunnel-fly
CONF_FILE="$CONF_DIR/agent.yaml"
ENV_FILE="$CONF_DIR/agent.env"
UNIT_PATH=/usr/lib/systemd/system/tunnel-agent.service
SERVICE=tunnel-agent
USER_NAME=tunnel-fly
GROUP_NAME=tunnel-fly
STATE_DIR=/var/lib/tunnel-fly
RECEIVE_DIR="$STATE_DIR/received"
LOG_DIR=/var/log/tunnel-fly

die() { echo "ERROR: $*" >&2; exit 1; }
info() { echo "==> $*"; }

[ "$(id -u)" -eq 0 ] || die "请以 root 运行（sudo sh install.sh）"

has_systemd() {
  [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1
}

ensure_user() {
  if ! getent group "$GROUP_NAME" >/dev/null 2>&1; then
    groupadd --system "$GROUP_NAME" 2>/dev/null || addgroup --system "$GROUP_NAME"
  fi
  if ! getent passwd "$USER_NAME" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin -g "$GROUP_NAME" "$USER_NAME" 2>/dev/null || \
      adduser --system --no-create-home --shell /usr/sbin/nologin --ingroup "$GROUP_NAME" "$USER_NAME"
  fi
}

# 是否已配置真实配对 Token（/etc/tunnel-fly/agent.env 的 TUNNEL_TOKEN 或 agent.yaml 的字面量 token）
token_configured() {
  if [ -f "$ENV_FILE" ]; then
    val=$(sed -n 's/^[[:space:]]*TUNNEL_TOKEN[[:space:]]*=[[:space:]]*//p' "$ENV_FILE" | tail -n 1 | tr -d " \"'\r")
    case "$val" in
      ""|tkn_replace_with_a_random_secret) ;;
      *) return 0 ;;
    esac
  fi
  if [ -f "$CONF_FILE" ]; then
    val=$(sed -n 's/^[[:space:]]*token[[:space:]]*:[[:space:]]*//p' "$CONF_FILE" | tail -n 1 | tr -d " \"'\r")
    case "$val" in
      ""|tkn_replace_with_a_random_secret|\$\{*|\$*) ;;
      *) return 0 ;;
    esac
  fi
  return 1
}

install_all() {
  info "创建系统用户 $USER_NAME"
  ensure_user
  install -d -m 0750 -o root -g "$GROUP_NAME" "$CONF_DIR"
  info "安装二进制到 $BIN_PATH"
  install -m 0755 "$SCRIPT_DIR/tunnel-agent" "$BIN_PATH"
  if [ -f "$CONF_FILE" ]; then
    info "保留已有配置 $CONF_FILE"
  else
    install -m 0640 -o root -g "$GROUP_NAME" "$SCRIPT_DIR/agent.yaml" "$CONF_FILE"
    info "已安装配置模板 $CONF_FILE"
  fi
  if [ -f "$ENV_FILE" ]; then
    info "保留已有环境变量文件 $ENV_FILE"
  else
    install -m 0600 -o root -g root "$SCRIPT_DIR/agent.env.example" "$ENV_FILE"
    info "已安装环境变量模板 $ENV_FILE"
  fi
  install -m 0644 -o root -g root "$SCRIPT_DIR/tunnel-agent.service" "$UNIT_PATH"
  install -d -m 0700 -o "$USER_NAME" -g "$GROUP_NAME" "$STATE_DIR"
  install -d -m 0750 -o "$USER_NAME" -g "$GROUP_NAME" "$RECEIVE_DIR"
  install -d -m 0755 -o "$USER_NAME" -g "$GROUP_NAME" "$LOG_DIR"
  if has_systemd; then
    systemctl daemon-reload
    if [ "$(systemctl is-active "$SERVICE" 2>/dev/null || true)" = "active" ]; then
      info "重启已运行的服务 $SERVICE"
      systemctl try-restart "$SERVICE" || true
    elif token_configured; then
      info "检测到已配置配对 Token，启用并启动 $SERVICE"
      systemctl enable --now "$SERVICE"
    else
      info "尚未配置配对 Token，服务暂未启动"
      echo "    请编辑 $ENV_FILE 设置 TUNNEL_TOKEN=<配对 Token>（或修改 $CONF_FILE 中的 client.token），然后执行："
      echo "      systemctl enable --now $SERVICE"
    fi
  else
    echo "==> 未检测到运行中的 systemd，已跳过服务注册；可手动前台运行："
    echo "    $BIN_PATH -config $CONF_FILE"
  fi
  echo "==> 安装完成。状态：systemctl status $SERVICE；日志：journalctl -u $SERVICE -f"
}

uninstall_all() {
  purge="${1:-}"
  if has_systemd; then
    systemctl stop "$SERVICE" >/dev/null 2>&1 || true
    systemctl disable "$SERVICE" >/dev/null 2>&1 || true
  fi
  rm -f "$BIN_PATH" "$UNIT_PATH"
  if has_systemd; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if [ "$purge" = "--purge" ]; then
    rm -rf "$CONF_DIR" "$STATE_DIR" "$LOG_DIR"
    if getent passwd "$USER_NAME" >/dev/null 2>&1; then userdel "$USER_NAME" >/dev/null 2>&1 || true; fi
    if getent group "$GROUP_NAME" >/dev/null 2>&1; then groupdel "$GROUP_NAME" >/dev/null 2>&1 || true; fi
    info "已彻底卸载（含配置、状态、日志目录与系统用户）"
  else
    info "已卸载二进制与 systemd 单元；配置目录 $CONF_DIR、状态目录 $STATE_DIR 已保留"
    echo "    彻底清理请执行：sudo sh install.sh uninstall --purge"
  fi
}

case "${1:-install}" in
  install) install_all ;;
  uninstall) uninstall_all "${2:-}" ;;
  -h|--help|help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) echo "用法: $0 [install|uninstall [--purge]]" >&2; exit 2 ;;
esac
