"""Protect VPS management traffic from OpenVPN-pushed default routes."""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
import threading
from collections.abc import Callable

TABLE = "18787"
PRIORITY = "100"
ROUTE_PROBE = "1.1.1.1"
_CONFIGURE_LOCK = threading.Lock()
Command = Callable[[list[str]], str]


def _ip_binary() -> str:
    binary = shutil.which("ip")
    if not binary:
        raise RuntimeError("未找到 iproute2 的 ip 命令")
    return binary


def _run_ip(args: list[str]) -> str:
    try:
        result = subprocess.run([_ip_binary(), *args], check=True, capture_output=True, text=True, timeout=5)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip().replace("\n", " ")[:300]
        raise RuntimeError(f"ip {' '.join(args)} 执行失败：{detail or f'退出码 {exc.returncode}'}") from exc
    return result.stdout.strip()


def _run_sysctl(dev: str) -> None:
    binary = shutil.which("sysctl")
    if not binary:
        raise RuntimeError("未找到 sysctl 命令")
    # Linux maps dots in interface names to slashes in conf paths.
    key = f"net/ipv4/conf/{dev}/rp_filter"
    try:
        subprocess.run([binary, "-w", f"{key}=2"], check=True, capture_output=True, text=True, timeout=5)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip().replace("\n", " ")[:300]
        raise RuntimeError(f"无法设置 {key}=2：{detail or f'退出码 {exc.returncode}'}") from exc


def discover_uplink(run: Command = _run_ip) -> tuple[str, str, str | None, str]:
    """Return interface, source address, gateway, and connected IPv4 subnet."""
    route = run(["-4", "route", "get", ROUTE_PROBE]).split()
    try:
        dev = route[route.index("dev") + 1]
        source = str(ipaddress.IPv4Address(route[route.index("src") + 1]))
    except (ValueError, IndexError) as exc:
        raise RuntimeError(f"无法从当前 IPv4 路由识别出口网卡和源地址：{' '.join(route)}") from exc
    if dev.startswith(("tun", "tap", "wg", "ppp", "tailscale", "zt", "ipsec", "vpn")):
        raise RuntimeError(f"当前路由指向隧道网卡 {dev}。请先断开其他 VPN，再连接 ExitWeave")

    gateway = None
    if "via" in route:
        try:
            gateway = str(ipaddress.IPv4Address(route[route.index("via") + 1]))
        except (ValueError, IndexError) as exc:
            raise RuntimeError(f"无法识别默认网关：{' '.join(route)}") from exc

    addresses = run(["-o", "-4", "addr", "show", "dev", dev])
    subnet = None
    for line in addresses.splitlines():
        fields = line.split()
        if "inet" not in fields:
            continue
        try:
            interface = ipaddress.ip_interface(fields[fields.index("inet") + 1])
        except (ValueError, IndexError):
            continue
        if str(interface.ip) == source:
            subnet = str(interface.network)
            break
    if subnet is None:
        raise RuntimeError(f"网卡 {dev} 上找不到路由源地址 {source} 对应的 IPv4 子网")
    return dev, source, gateway, subnet


def _rule_parts(line: str) -> tuple[str, str | None, str | None]:
    fields = line.split()
    priority = fields[0].rstrip(":") if fields else ""
    source = fields[fields.index("from") + 1] if "from" in fields and fields.index("from") + 1 < len(fields) else None
    table = None
    for key in ("lookup", "table"):
        if key in fields and fields.index(key) + 1 < len(fields):
            table = fields[fields.index(key) + 1]
            break
    return priority, source, table


def management_source_address(run: Command = _run_ip) -> str | None:
    """Return the IPv4 source protected by ExitWeave's management rule."""
    try:
        rules = run(["-4", "rule", "show"])
    except (OSError, RuntimeError, ValueError):
        return None
    for line in rules.splitlines():
        priority, source, table = _rule_parts(line)
        if priority != PRIORITY or table != TABLE or not source or source == "all":
            continue
        try:
            return str(ipaddress.ip_interface(source).ip)
        except ValueError:
            continue
    return None


def configure(run: Command = _run_ip, set_rp_filter: Callable[[str], None] = _run_sysctl) -> tuple[str, str, str | None, str]:
    """Install and verify a reserved source-policy route before starting OpenVPN."""
    with _CONFIGURE_LOCK:
        dev, source, gateway, subnet = discover_uplink(run)
        rules = run(["-4", "rule", "show"])
        expected = ipaddress.IPv4Network(f"{source}/32")
        target_present = False
        stale_rules: list[tuple[str, str]] = []
        for line in rules.splitlines():
            priority, rule_source, table = _rule_parts(line)
            if priority == PRIORITY and table not in (None, TABLE):
                raise RuntimeError(f"策略优先级 {PRIORITY} 已被其他路由表占用，未修改路由：{line}")
            if table != TABLE:
                continue
            if not priority.isdigit() or rule_source is None:
                raise RuntimeError(f"保留路由表 {TABLE} 中有无法安全迁移的策略规则：{line}")
            fields = line.split()
            lookup_key = "lookup" if "lookup" in fields else "table"
            if fields != [f"{priority}:", "from", rule_source, lookup_key, TABLE]:
                raise RuntimeError(f"保留路由表 {TABLE} 中存在带额外匹配条件的策略规则：{line}")
            if rule_source == "all":
                raise RuntimeError(f"保留路由表 {TABLE} 中有非源地址规则，未修改路由：{line}")
            try:
                normalized = ipaddress.IPv4Network(rule_source, strict=False)
            except ValueError as exc:
                raise RuntimeError(f"保留路由表 {TABLE} 中的源地址无法识别：{line}") from exc
            if priority == PRIORITY and normalized == expected:
                target_present = True
            else:
                stale_rules.append((priority, rule_source))

        # Table 18787 is ExitWeave's reserved table. Remove only source rules
        # in that table, which may point at an address from an older DHCP lease.
        for priority, old_source in stale_rules:
            run(["-4", "rule", "del", "priority", priority, "from", old_source, "table", TABLE])

        run(["-4", "route", "replace", "table", TABLE, subnet, "dev", dev, "scope", "link", "src", source])
        default = ["-4", "route", "replace", "table", TABLE, "default"]
        if gateway:
            default += ["via", gateway]
            if ipaddress.IPv4Address(gateway) not in ipaddress.IPv4Network(subnet):
                default.append("onlink")
        default += ["dev", dev, "src", source]
        run(default)
        if not target_present:
            run(["-4", "rule", "add", "priority", PRIORITY, "from", f"{source}/32", "table", TABLE])

        check = run(["-4", "route", "get", ROUTE_PROBE, "from", source]).split()
        if "dev" not in check or check[check.index("dev") + 1] != dev or "table" not in check or check[check.index("table") + 1] != TABLE:
            raise RuntimeError(f"管理流量验证失败，路由查询结果为：{' '.join(check)}")
        if gateway and ("via" not in check or check[check.index("via") + 1] != gateway):
            raise RuntimeError(f"管理流量没有经过原网关 {gateway}，路由查询结果为：{' '.join(check)}")

        set_rp_filter(dev)
        return dev, source, gateway, subnet
