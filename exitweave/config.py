"""配置与环境变量

使用标准库实现，无第三方依赖。
所有配置均通过环境变量或默认值提供。
"""

import os
from pathlib import Path

VERSION = "0.1.0"

# ── 更新相关 --------------------------------------------------
UPDATE_REPOSITORY = "https://github.com/fengyuemoo/ExitWeave.git"
UPDATE_BRANCH = "main"
UPDATE_GITHUB_API = "https://api.github.com/repos/fengyuemoo/ExitWeave/commits/main"

# ── UI 面板 --------------------------------------------------
# Web 面板监听端口
UI_PORT = int(os.environ.get("EXITWEAVE_UI_PORT", "8787"))
UI_HOST = os.environ.get("EXITWEAVE_UI_HOST", "127.0.0.1")
ADMIN_TOKEN = os.environ.get("EXITWEAVE_ADMIN_TOKEN", "")
PANEL_DOMAIN = os.environ.get("EXITWEAVE_PANEL_DOMAIN", "").strip().lower().rstrip(".")

# SOCKS5 出口端口基准（每条隧道在此基础上自动递增）
PROXY_BASE_PORT = int(os.environ.get("EXITWEAVE_PROXY_BASE_PORT", "20000"))
# SOCKS5 端口最大上限（避开系统常用服务端口区间 0-1023 + 1024-20000 保留区）
PROXY_PORT_MAX = int(os.environ.get("EXITWEAVE_PROXY_PORT_MAX", "60000"))

# 节点拉取间隔（秒），建议 300-900
FETCH_INTERVAL = int(os.environ.get("EXITWEAVE_FETCH_INTERVAL", "600"))

# IP 类型筛选：是否仅使用家宽住宅 IP
RESIDENTIAL_ONLY = os.environ.get("EXITWEAVE_RESIDENTIAL_ONLY", "0") == "1"

# ── VPNGate 相关 ----------------------------------------------
# VPNGate API HTTPS URL
VPNGATE_API_HTTPS_URL = os.environ.get(
    "VPNGATE_API_HTTPS_URL",
    "https://www.vpngate.net/api/iphone/".strip()
).strip()

# VPNGate CSV 本地快照路径（无则自动从 API 拉取并缓存）
VPNGATE_DATA_DIR = Path(
    os.environ.get("VPNGATE_DATA_DIR", "vpngate_data")
).resolve()

# VPNGate 镜像：优先使用 GitHub Pages 镜像
VPNGATE_MIRROR_HTTPS_URL = os.environ.get("VPNGATE_MIRROR_HTTPS_URL", "").strip() or None

# ── IP 类型识别相关 -----------------------------------------
# ipquery.io 与 ipapi.is API 冷却（秒），默认 300
IP_QUERY_COOLDOWN = int(os.environ.get("EXITWEAVE_IP_QUERY_COOLDOWN", "300"))

# ASN 数据库本地缓存 TTL（秒），默认 7 天
ASN_CACHE_TTL = int(os.environ.get("EXITWEAVE_ASN_CACHE_TTL", "604800"))

# ── SOCKS5 服务端相关 ---------------------------------------
# SOCKS5 最大并发连接数
SOCKS_MAX_CONNECTIONS = int(os.environ.get("EXITWEAVE_SOCKS_MAX_CONNS", "256"))

# Proxy egress interface. OpenVPN uses tun0 by default on the supported VPS.
PROXY_INTERFACE = os.environ.get("EXITWEAVE_PROXY_INTERFACE", "tun0").strip()

# sing-box 协议服务端口。三个协议使用不同端口，避免互相抢占监听端口。
VLESS_PORT = int(os.environ.get("EXITWEAVE_VLESS_PORT", "20001"))
VMESS_PORT = int(os.environ.get("EXITWEAVE_VMESS_PORT", "20002"))
TROJAN_PORT = int(os.environ.get("EXITWEAVE_TROJAN_PORT", "20003"))
SUBSCRIPTION_PORT = int(os.environ.get("EXITWEAVE_SUBSCRIPTION_PORT", "443"))
SING_BOX_BIN = os.environ.get("EXITWEAVE_SING_BOX_BIN", "sing-box")
CERTBOT_BIN = os.environ.get("EXITWEAVE_CERTBOT_BIN", "certbot")
LETSENCRYPT_LIVE_DIR = Path(os.environ.get(
    "EXITWEAVE_LETSENCRYPT_LIVE_DIR", "/etc/letsencrypt/live"
))

# 本地代理用户名（如设置则启用 SOCKS5 认证）
LOCAL_PROXY_USER = os.environ.get("LOCAL_PROXY_USER", "")
LOCAL_PROXY_PASS = os.environ.get("LOCAL_PROXY_PASS", "")

# ── 国家/路由相关 -------------------------------------------
# 默认不锁定国家地区
FORCE_COUNTRY = os.environ.get("EXITWEAVE_FORCE_COUNTRY", "").strip() or None

# 发现节点的国家代码（逗号分隔）
DISCOVERY_COUNTRIES = os.environ.get("EXITWEAVE_DISCOVERY_COUNTRIES", "").strip() or None

# ── 工作目录 ------------------------------------------------
# 所有生成的配置、快照、配置文件的根目录
WORK_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = WORK_ROOT / "data"
OPENVPN_BIN = os.environ.get("EXITWEAVE_OPENVPN_BIN", "openvpn")
IP_BIN = os.environ.get("EXITWEAVE_IP_BIN", "ip")

# 确保必要目录存在
DATA_DIR.mkdir(parents=True, exist_ok=True)


# ── 多出口槽位 ------------------------------------------------
MAX_SLOTS = 10

def slot_interface(slot: int) -> str:
    """Slot 1 keeps the legacy interface; other slots get tun1..tun9."""
    return PROXY_INTERFACE if slot == 1 else f"tun{slot - 1}"

def slot_socks_port(slot: int) -> int:
    """Slot 1 keeps 20000; slots 2-10 use 21002-21010."""
    return PROXY_BASE_PORT if slot == 1 else 21000 + slot
