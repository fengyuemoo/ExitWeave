"""VPNGate 节点加载与出口 IP 类型识别。

类型识别依次使用数据源显式标记、IP 信誉 API、ASN 分类。普通 ISP ASN
只能作为中等置信度的住宅线索，面板应展示置信度和来源供用户判断。
"""

from __future__ import annotations

import base64
import concurrent.futures
import csv
import http.client
import ipaddress
import json
import logging
import os
import re
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import config
from . import management_route

logger = logging.getLogger(__name__)

IP_CACHE_FILE = config.DATA_DIR / "ip_cache.json"
IP_CACHE_TTL = 7 * 24 * 60 * 60
CLASSIFICATION_VERSION = 1
_cache_lock = threading.RLock()
_provider_lock = threading.Lock()
_provider_cooldowns: dict[str, float] = {}
_asn_cache: dict[str, tuple[str, float]] = {}
_DATACENTER_RE = re.compile(
    r"(?:\b(?:cloud|colo|colocation|data[ -]?center|hosting|servers?|vps)\b|softether)",
    re.IGNORECASE,
)

COUNTRY_TRANSLATIONS = {
    "Japan": "日本", "Korea Republic of": "韩国", "Korea": "韩国",
    "Republic of Korea": "韩国", "Thailand": "泰国", "United States": "美国",
    "United Kingdom": "英国", "Russian Federation": "俄罗斯", "Russian": "俄罗斯",
    "Viet Nam": "越南", "Vietnam": "越南", "China": "中国", "Taiwan": "台湾",
    "Taiwan Province of China": "台湾", "Hong Kong": "香港", "Singapore": "新加坡",
    "Malaysia": "马来西亚", "Indonesia": "印度尼西亚", "India": "印度",
    "Philippines": "菲律宾", "Australia": "澳大利亚", "New Zealand": "新西兰",
    "Canada": "加拿大", "Ukraine": "乌克兰", "France": "法国", "Germany": "德国",
    "Netherlands": "荷兰", "Sweden": "瑞典", "Norway": "挪威", "Spain": "西班牙",
    "Turkey": "土耳其", "South Africa": "南非", "Brazil": "巴西", "Argentina": "阿根廷",
    "Chile": "智利", "Mexico": "墨西哥", "Egypt": "埃及", "Romania": "罗马尼亚",
    "Poland": "波兰", "Kazakhstan": "哈萨克斯坦", "Georgia": "格鲁吉亚",
    "Mongolia": "蒙古", "Saudi Arabia": "沙特阿拉伯", "Iran": "伊朗", "Iraq": "伊拉克",
    "Colombia": "哥伦比亚", "Cambodia": "柬埔寨", "Ireland": "爱尔兰", "Italy": "意大利",
    "Switzerland": "瑞士", "Belgium": "比利时", "Austria": "奥地利", "Denmark": "丹麦",
    "Finland": "芬兰", "Portugal": "葡萄牙", "Greece": "希腊", "Czech Republic": "捷克",
    "Hungary": "匈牙利", "Israel": "以色列", "United Arab Emirates": "阿联酋",
    "UAE": "阿联酋", "Macao": "澳门", "Macau": "澳门", "Iceland": "冰岛",
    "Luxembourg": "卢森堡",
}


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_vpngate_rows(text: str) -> list[dict[str, str]]:
    """解析 VPNGate 的 *vpn_servers + CSV 格式。"""
    lines = text.lstrip("\ufeff").splitlines()
    if lines and lines[0].strip() == "*vpn_servers":
        lines = lines[1:]
    if not lines:
        return []
    reader = csv.DictReader(lines)
    return [dict(row) for row in reader if row.get("#HostName")]


def decode_config(encoded: str) -> str:
    try:
        return base64.b64decode(encoded, validate=True).decode("utf-8", errors="replace")
    except (ValueError, TypeError):
        return ""


def parse_remote(config_text: str, fallback_ip: str = "") -> tuple[str, int, str]:
    host, port, proto = fallback_ip, 0, "unknown"
    for raw in config_text.splitlines():
        parts = raw.strip().split()
        if not parts or parts[0].startswith(("#", ";")):
            continue
        if parts[0].lower() == "proto" and len(parts) > 1:
            proto = parts[1].lower()
        elif parts[0].lower() == "remote" and len(parts) >= 3:
            host, port = parts[1], safe_int(parts[2])
            if len(parts) > 3:
                proto = parts[3].lower()
            break
    return host, port, proto


def row_to_node(row: dict[str, str], config_text: str) -> dict[str, Any]:
    ip = str(row.get("IP", "")).strip()
    remote_host, remote_port, proto = parse_remote(config_text, ip)
    country_long = str(row.get("CountryLong", "")).strip()
    hostname = str(row.get("#HostName", "")).strip()
    return {
        "id": f"{hostname}_{ip}_{remote_port}_{proto}", "hostname": hostname,
        "ip": ip, "remote_host": remote_host, "remote_port": remote_port, "proto": proto,
        "score": safe_int(row.get("Score")), "ping": safe_int(row.get("Ping")),
        "speed": safe_int(row.get("Speed")), "num_vpn_sessions": safe_int(row.get("NumVpnSessions")),
        "uptime": safe_int(row.get("Uptime")), "total_users": safe_int(row.get("TotalUsers")),
        "total_traffic": safe_int(row.get("TotalTraffic")), "log_type": row.get("LogType", ""),
        "operator": row.get("Operator", ""), "message": row.get("Message", ""),
        "country": COUNTRY_TRANSLATIONS.get(country_long, country_long),
        "country_short": str(row.get("CountryShort", "")).strip().upper(),
        "config": config_text, "ip_type": "unknown", "ip_type_reason": "not_checked",
        "ip_type_confidence": "low", "ip_type_sources": [],
    }


def _read_snapshot(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig", errors="replace")


class _BoundHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, source_address: str):
        super().__init__()
        self.source_address = source_address

    def http_open(self, request):
        return self.do_open(
            lambda host, **kwargs: http.client.HTTPConnection(
                host, source_address=(self.source_address, 0), **kwargs
            ),
            request,
        )


class _BoundHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, source_address: str):
        self.source_address = source_address
        self.context = ssl.create_default_context()
        super().__init__(context=self.context, check_hostname=True)

    def https_open(self, request):
        return self.do_open(
            lambda host, **kwargs: http.client.HTTPSConnection(
                host, source_address=(self.source_address, 0), **kwargs
            ),
            request,
            context=self.context,
            check_hostname=True,
        )


def management_source() -> str | None:
    """Find the VPS uplink address preserved by the management route."""
    return management_route.management_source_address()


def _urlopen(request: urllib.request.Request, timeout: float,
             source_address: str | None = None):
    if not source_address:
        return urllib.request.urlopen(request, timeout=timeout)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _BoundHTTPHandler(source_address),
        _BoundHTTPSHandler(source_address),
    )
    return opener.open(request, timeout=timeout)


def fetch_candidates() -> list[dict[str, Any]]:
    """尝试本地 CSV、配置的 HTTPS 镜像和 VPNGate API。"""
    sources: list[tuple[str, bool]] = []
    if config.VPNGATE_DATA_DIR.exists():
        sources.extend((str(p), True) for p in sorted(config.VPNGATE_DATA_DIR.glob("*.csv")))
    if config.VPNGATE_MIRROR_HTTPS_URL:
        sources.append((config.VPNGATE_MIRROR_HTTPS_URL, False))
    if config.VPNGATE_API_HTTPS_URL:
        sources.append((config.VPNGATE_API_HTTPS_URL, False))
    source_address = management_source()
    for source, local in sources:
        try:
            if local:
                text = _read_snapshot(Path(source))
            else:
                request = urllib.request.Request(source, headers={"User-Agent": "ExitWeave/0.1"})
                with _urlopen(request, timeout=20, source_address=source_address) as response:
                    text = response.read(32 * 1024 * 1024).decode("utf-8-sig", errors="replace")
            rows = parse_vpngate_rows(text)
            nodes = []
            for row in rows:
                encoded = str(row.get("OpenVPN_ConfigData_Base64", "")).strip()
                decoded = decode_config(encoded)
                node = row_to_node(row, decoded)
                if node["ip"] and decoded:
                    nodes.append(node)
            if nodes:
                return nodes
        except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
            logger.warning("节点源不可用 source=%s error=%s: %s", source, type(exc).__name__, exc)
            continue
        if not nodes:
            logger.warning("节点源返回 0 个有效节点 source=%s", source)
    return []


def public_ip(value: Any) -> str:
    if not isinstance(value, str) or "%" in value:
        return ""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return ""
    return str(address) if address.is_global and not address.is_multicast else ""


def classify_ip_type(item: dict[str, Any]) -> tuple[str, str]:
    """识别 API 提供的显式 mobile/hosting 字段。"""
    if item.get("mobile") is True:
        return "mobile", "mobile_flag"
    if item.get("hosting") is True:
        return "hosting", "hosting_flag"
    provider = " ".join(str(item.get(k) or "") for k in ("isp", "org", "as", "asname"))
    if not provider.strip():
        return "unknown", "missing_provider_data"
    if item.get("proxy") is True and _DATACENTER_RE.search(provider):
        return "hosting", "proxy_provider_datacenter"
    return "unknown", "network_type_unconfirmed"


def classification_confidence(reason: str) -> str:
    if reason in {"mobile_flag", "hosting_flag", "secondary_datacenter", "secondary_mobile"}:
        return "high"
    if reason in {"asn_isp", "asn_hosting"}:
        return "medium"
    return "low"


def load_ip_cache() -> dict[str, dict[str, Any]]:
    with _cache_lock:
        try:
            value = json.loads(IP_CACHE_FILE.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}


def save_ip_cache(cache: dict[str, dict[str, Any]]) -> None:
    """原子写缓存，避免进程中断留下半份 JSON。"""
    with _cache_lock:
        try:
            config.DATA_DIR.mkdir(parents=True, exist_ok=True)
            now = time.time()
            clean = {ip: entry for ip, entry in cache.items()
                     if isinstance(entry, dict) and isinstance(entry.get("cached_at"), (int, float))
                     and 0 <= now - entry["cached_at"] < IP_CACHE_TTL}
            fd, name = tempfile.mkstemp(prefix=".ip-cache-", dir=config.DATA_DIR)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(clean, stream, ensure_ascii=False, indent=2)
                Path(name).replace(IP_CACHE_FILE)
            finally:
                Path(name).unlink(missing_ok=True)
        except OSError:
            pass


def provider_json(request: urllib.request.Request, limit: int = 65536) -> Any:
    host = urllib.parse.urlsplit(request.full_url).hostname or ""
    with _provider_lock:
        if _provider_cooldowns.get(host, 0) > time.monotonic():
            return None
    request.add_header("Accept", "application/json")
    request.add_header("User-Agent", "ExitWeave-IP/0.1")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            raw = response.read(limit + 1)
        return json.loads(raw) if len(raw) <= limit else None
    except urllib.error.HTTPError as exc:
        delay = config.IP_QUERY_COOLDOWN
        if exc.code == 403:
            delay = max(delay, 86400)
        elif exc.code >= 500:
            delay = max(delay, 30)
        with _provider_lock:
            _provider_cooldowns[host] = max(_provider_cooldowns.get(host, 0), time.monotonic() + delay)
        return None
    except (OSError, ValueError, TimeoutError):
        return None


def parse_ip_report(ip: str, data: Any, source: str) -> dict[str, Any]:
    if not isinstance(data, dict) or data.get("error") or data.get("is_bogon") is True:
        return {}
    reported = public_ip(data.get("ip"))
    if reported != ip:
        return {}
    if source == "ipquery.io":
        network = data.get("isp") if isinstance(data.get("isp"), dict) else {}
        owner, asn = network.get("org") or network.get("isp"), network.get("asn")
        risk = data.get("risk")
        location = data.get("location")
    else:
        company, network = data.get("company"), data.get("asn")
        owner = company.get("name") if isinstance(company, dict) else company
        asn = network.get("asn") if isinstance(network, dict) else network
        if not owner and isinstance(network, dict):
            owner = network.get("org") or network.get("descr")
        risk, location = data, data.get("location") or data
    risk = risk if isinstance(risk, dict) else {}
    location = location if isinstance(location, dict) else {}
    if risk.get("is_mobile") is True:
        kind, reason = "mobile", "secondary_mobile"
    elif risk.get("is_datacenter") is True:
        kind, reason = "hosting", "secondary_datacenter"
    else:
        kind, reason = "unknown", "network_type_unconfirmed"
    place = " · ".join(dict.fromkeys(x for x in (
        location.get("country"), location.get("state") or location.get("region"), location.get("city")
    ) if isinstance(x, str) and x))
    owner = owner.strip() if isinstance(owner, str) else ""
    asn = str(asn) if isinstance(asn, (str, int)) and not isinstance(asn, bool) else ""
    proxy = any(risk.get(k) is True for k in ("is_proxy", "is_vpn", "is_tor"))
    if not (owner or asn or place or kind != "unknown"):
        return {}
    return {
        "owner": owner, "asn": asn, "location": place,
        "geo_country_short": str(location.get("country_code") or "").upper(),
        "ip_type": kind, "ip_type_reason": reason,
        "ip_type_confidence": classification_confidence(reason),
        "is_proxy": proxy, "is_mobile": kind == "mobile", "is_hosting": kind == "hosting",
        "ip_type_sources": [source],
    }


def query_public_ip(ip: str) -> dict[str, Any]:
    for source, url in (
        ("ipquery.io", f"https://api.ipquery.io/{ip}?format=json"),
        ("ipapi.is", f"https://api.ipapi.is/?q={ip}"),
    ):
        report = parse_ip_report(ip, provider_json(urllib.request.Request(url)), source)
        if report:
            return report
    return {}


def asn_category(value: Any) -> str:
    match = re.match(r"^(?:AS)?(\d{1,10})(?:\s|$)", str(value or ""), re.I)
    if not match or not 0 < int(match[1]) <= 4294967295:
        return ""
    number = match[1]
    with _cache_lock:
        cached = _asn_cache.get(number)
        if cached and cached[1] > time.monotonic():
            return cached[0]
    url = f"https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/{number}/aggregated.json"
    data = provider_json(urllib.request.Request(url), 512 * 1024)
    valid = isinstance(data, dict) and str(data.get("asn")) == number and isinstance(data.get("metadata"), dict)
    category = str(data["metadata"].get("category") or "unclassified") if valid else ""
    with _cache_lock:
        _asn_cache[number] = (category, time.monotonic() + (config.ASN_CACHE_TTL if valid else 300))
    return category


def apply_ip_cache_entry(node: dict[str, Any], entry: dict[str, Any]) -> None:
    for key in ("owner", "asn", "location", "geo_country_short", "ip_type", "ip_type_reason",
                "ip_type_confidence", "is_proxy", "is_mobile", "is_hosting", "ip_type_sources"):
        if key in entry:
            node[key] = entry[key]


def enrich_ip_info(nodes: list[dict[str, Any]]) -> None:
    """并发查询不同出口 IP，去重并使用持久化缓存。"""
    cache = load_ip_cache()
    now = time.time()
    pending: list[str] = []
    by_ip: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        ip = public_ip(node.get("ip") or node.get("remote_host"))
        if not ip:
            node.setdefault("ip_type", "unknown")
            node.setdefault("ip_type_reason", "invalid_or_nonpublic_ip")
            continue
        by_ip.setdefault(ip, []).append(node)
        entry = cache.get(ip)
        if isinstance(entry, dict) and entry.get("classification_version") == CLASSIFICATION_VERSION:
            age = now - entry.get("cached_at", 0)
            ttl = 300 if entry.get("retry_lookup") else IP_CACHE_TTL
            if 0 <= age < ttl:
                for target in by_ip[ip]:
                    apply_ip_cache_entry(target, entry)
                continue
        if ip not in pending:
            pending.append(ip)
    if pending:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(pending))) as pool:
            reports = dict(zip(pending, pool.map(query_public_ip, pending)))
        for ip, report in reports.items():
            if report:
                entry = {**report, "classification_version": CLASSIFICATION_VERSION, "cached_at": now,
                         "retry_lookup": report.get("ip_type") == "unknown"}
                cache[ip] = entry
                for node in by_ip[ip]:
                    apply_ip_cache_entry(node, entry)
        save_ip_cache(cache)
    # ASN 结果只作为中等置信度的网络类别线索
    for node in nodes:
        if node.get("ip_type") == "unknown" and node.get("asn"):
            category = asn_category(node["asn"])
            if category == "hosting":
                node.update(ip_type="hosting", ip_type_reason="asn_hosting", ip_type_confidence="medium", is_hosting=True)
                node.setdefault("ip_type_sources", []).append("ipverse/as-ip-blocks")
            elif category == "isp":
                node.update(ip_type="residential", ip_type_reason="asn_isp", ip_type_confidence="medium")
                node.setdefault("ip_type_sources", []).append("ipverse/as-ip-blocks")


def filter_candidates(nodes: list[dict[str, Any]], residential_only: bool | None = None) -> list[dict[str, Any]]:
    """住宅筛选只影响候选连接集合，节点原始类型仍保留给面板展示。"""
    enabled = config.RESIDENTIAL_ONLY if residential_only is None else residential_only
    return [node for node in nodes if node.get("ip_type") == "residential"] if enabled else list(nodes)
