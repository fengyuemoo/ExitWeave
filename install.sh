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
apt-get install -y git python3 openvpn iproute2 ca-certificates curl certbot

# Install sing-box from its official APT repository.
install -d -m 755 /etc/apt/keyrings
curl -fsSL https://sing-box.app/gpg.key -o /etc/apt/keyrings/sagernet.asc
chmod a+r /etc/apt/keyrings/sagernet.asc
cat > /etc/apt/sources.list.d/sagernet.sources <<'EOF'
Types: deb
URIs: https://deb.sagernet.org/
Suites: *
Components: *
Enabled: yes
Signed-By: /etc/apt/keyrings/sagernet.asc
EOF
apt-get update
apt-get install -y sing-box

if [[ -d "$INSTALL_DIR/.git" ]]; then
  git -C "$INSTALL_DIR" pull --ff-only origin main
else
  git clone --depth 1 --branch main "$REPOSITORY_URL" "$INSTALL_DIR"
fi

cd "$INSTALL_DIR"
python3 scripts/vps_preflight.py || fail "VPS 预检未通过。请查看上方结果后处理。"

install -d -o root -g root -m 700 "$ENV_DIR"
if [[ ! -e "$ENV_FILE" ]]; then
  install -o root -g root -m 600 /dev/null "$ENV_FILE"
fi
# Migrate the previous loopback-only installer config while preserving other settings.
mapfile -t runtime_config < <(python3 - "$ENV_FILE" <<'PY'
import secrets
import sys
from pathlib import Path

path = Path(sys.argv[1])
lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
values = {}
for line in lines:
    if "=" in line and not line.lstrip().startswith("#"):
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("\"'")
token = values.get("EXITWEAVE_ADMIN_TOKEN", "") or secrets.token_urlsafe(32)
host = values.get("EXITWEAVE_UI_HOST", "127.0.0.1")
if host in ("127.0.0.1", "localhost", ""):
    host = "0.0.0.0"
updates = {"EXITWEAVE_ADMIN_TOKEN": token, "EXITWEAVE_UI_HOST": host}
seen = set()
result = []
for line in lines:
    key = line.split("=", 1)[0].strip() if "=" in line and not line.lstrip().startswith("#") else None
    if key in updates:
        if key not in seen:
            result.append(f"{key}={updates[key]}")
            seen.add(key)
    else:
        result.append(line)
for key, value in updates.items():
    if key not in seen:
        result.append(f"{key}={value}")
path.write_text("\n".join(result).rstrip() + "\n", encoding="utf-8")
path.chmod(0o600)
print(token)
print(host)
print(values.get("EXITWEAVE_UI_PORT", "8787"))
PY
)
token="${runtime_config[0]}"
ui_host="${runtime_config[1]}"
ui_port="${runtime_config[2]}"
chown root:root "$ENV_FILE"
chmod 600 "$ENV_FILE"

if [[ -e "$UNIT_FILE" ]] && ! cmp -s deploy/exitweave.service "$UNIT_FILE"; then
  fail "$UNIT_FILE 已存在且内容不同，未覆盖现有 systemd 配置。"
fi
install -o root -g root -m 644 deploy/exitweave.service "$UNIT_FILE"
systemctl daemon-reload

if systemctl is-active --quiet exitweave; then
  systemctl restart exitweave
else
  systemctl start exitweave
fi
systemctl enable exitweave

# Refresh in-memory TLS certificates after Certbot renews them.
install -d -m 755 /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/exitweave-restart <<'EOF'
#!/bin/sh
systemctl restart exitweave.service
EOF
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/exitweave-restart
systemctl --no-pager --full status exitweave

printf '\n安装完成。服务已设置开机自启，没有连接 VPN 节点。\n'
printf '管理令牌：%s\n' "$token"
printf '请将此令牌保存在安全位置。它不会写入服务日志。\n'
public_ip="$(python3 - <<'PY' || true
import urllib.request
try:
    with urllib.request.urlopen("https://api.ipify.org", timeout=5) as response:
        print(response.read(128).decode("ascii").strip())
except Exception:
    pass
PY
)"
if [[ -n "$public_ip" ]]; then
  printf '管理面板：http://%s:%s/\n' "$public_ip" "$ui_port"
else
  printf '管理面板：无法自动识别 VPS 公网 IP，请使用 VPS 公网 IP 访问 http://<VPS公网IP>:%s/\n' "$ui_port"
fi
printf '监听地址：%s:%s\n' "$ui_host" "$ui_port"
printf '请在 VPS 服务商防火墙或安全组中允许 TCP %s 入站，并将来源限制为你的公网 IP。\n' "$ui_port"
printf '注意：当前面板使用 HTTP，公网传输没有 TLS 加密。\n'
