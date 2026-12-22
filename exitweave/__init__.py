"""ExitWeave · 出口编织

把 VPNGate 的海量免费节点织成一张可管理的"出口网"：
节点拉取 → OpenVPN 隧道 → SOCKS5 端口 → Web 面板（带 IP 类型徽标）。

借鉴自两个开源项目的设计思路：
- aimili-vpngate（Python）：VPNGate 节点拉取、三层 IP 识别、OpenVPN 管理
- fanout（Go）：SOCKS5 出口池、随机端口、凭据生成、订阅导出
"""

__version__ = "0.1.0"
