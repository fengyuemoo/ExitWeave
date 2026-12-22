"""Linux VPS 只读预检，不修改路由或系统配置。"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path


def command_output(args: list[str]) -> str:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=5, check=False)
        return (result.stdout or result.stderr).strip()
    except (OSError, subprocess.TimeoutExpired):
        return "不可用"


def main() -> int:
    checks: list[tuple[str, bool, str]] = []
    is_linux = platform.system() == "Linux"
    checks.append(("操作系统", is_linux, platform.platform()))
    checks.append(("root 权限", hasattr(os, "geteuid") and os.geteuid() == 0,
                   "已具备 root 权限" if hasattr(os, "geteuid") and os.geteuid() == 0 else "请用 sudo 运行预检"))
    openvpn = shutil.which("openvpn")
    checks.append(("OpenVPN", bool(openvpn), command_output([openvpn, "--version"]).splitlines()[0] if openvpn else "未安装"))
    tun = Path("/dev/net/tun")
    checks.append(("TUN 设备", tun.exists(), str(tun) if tun.exists() else "未发现 /dev/net/tun"))
    ip = shutil.which("ip")
    route = command_output([ip, "route", "show", "default"]) if ip else "未安装 iproute2"
    checks.append(("当前默认路由", bool(ip and route and route != "不可用"), route or "未发现默认路由"))
    print("ExitWeave Linux VPS 只读预检")
    print("该脚本不会启动 VPN，也不会修改路由。")
    for name, ok, detail in checks:
        print(f"[{ '通过' if ok else '需处理' }] {name}：{detail}")
    if is_linux and route and route != "不可用":
        print("ExitWeave 会在连接前自动检测 IPv4 出口并建立管理流量策略路由。")
        print("当前保护面向单 IPv4 出口，不覆盖 IPv6 或复杂多出口策略。")
        print("首次连接仍建议确认 VPS 带外控制台可用。")
    return 0 if all(ok for _, ok, _ in checks[:4]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
