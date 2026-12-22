#!/usr/bin/env bash
set -Eeuo pipefail

readonly REPOSITORY_URL="https://github.com/fengyuemoo/ExitWeave.git"
readonly INSTALL_DIR="/opt/ExitWeave"
readonly ENV_DIR="/etc/exitweave"
readonly ENV_FILE="/etc/exitweave/exitweave.env"
readonly UNIT_FILE="/etc/systemd/system/exitweave.service"

fail() {
  printf 'ExitWeave 安装停止：%s\n' "$1" >&2
  exit 1
}

if [[ "$EUID" -ne 0 ]]; then
  fail "请使用 sudo bash install.sh 运行。"
fi

if [[ ! -r /etc/os-release ]]; then
  fail "无法识别 Linux 发行版。"
fi
# shellcheck disable=SC1091
. /etc/os-release
case "$ID" in
  ubuntu|debian) ;;
  *) fail "仅支持 Ubuntu/Debian，检测到 $PRETTY_NAME。" ;;
esac

if [[ -e "$INSTALL_DIR" ]]; then
  [[ -d "$INSTALL_DIR/.git" ]] || fail "$INSTALL_DIR 已存在且不是 Git 仓库，未覆盖任何文件。"
  origin="$(git -C "$INSTALL_DIR" remote get-url origin 2>/dev/null || true)"
  [[ "$origin" == "$REPOSITORY_URL" || "$origin" == "git@github.com:fengyuemoo/ExitWeave.git" ]] || fail "$INSTALL_DIR 的 origin 不是预期仓库，未修改现有目录。"
  [[ -z "$(git -C "$INSTALL_DIR" status --porcelain)" ]] || fail "$INSTALL_DIR 有未提交修改，未覆盖现有文件。"
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y git python3 openvpn iproute2 ca-certificates

if [[ -d "$INSTALL_DIR/.git" ]]; then
  git -C "$INSTALL_DIR" pull --ff-only origin main
else
  git clone --depth 1 --branch main "$REPOSITORY_URL" "$INSTALL_DIR"
fi

cd "$INSTALL_DIR"
python3 scripts/vps_preflight.py || fail "VPS 预检未通过。请查看上方结果后处理。"

install -d -o root -g root -m 700 "$ENV_DIR"
if [[ ! -e "$ENV_FILE" ]]; then
  token="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  umask 077
  printf 'EXITWEAVE_ADMIN_TOKEN=%s\nEXITWEAVE_UI_HOST=127.0.0.1\n' "$token" > "$ENV_FILE"
fi
chown root:root "$ENV_FILE"
chmod 600 "$ENV_FILE"

if [[ -e "$UNIT_FILE" ]] && ! cmp -s deploy/exitweave.service "$UNIT_FILE"; then
  fail "$UNIT_FILE 已存在且内容不同，未覆盖现有 systemd 配置。"
fi
install -o root -g root -m 644 deploy/exitweave.service "$UNIT_FILE"
systemctl daemon-reload

if systemctl is-active --quiet exitweave; then
  printf 'ExitWeave 服务已在运行，未重启。\n'
else
  systemctl start exitweave
fi
systemctl --no-pager --full status exitweave

printf '\n安装完成。服务尚未设置开机自启，也没有连接 VPN 节点。\n'
printf '令牌文件：%s（权限仅 root 可读）\n' "$ENV_FILE"
printf '面板监听：127.0.0.1:8787。请通过 SSH 本地端口转发访问。\n'
