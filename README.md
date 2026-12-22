# ExitWeave · 出口编织

ExitWeave 是一个 Python 标准库实现的 Linux VPS 实验项目。它读取 VPNGate 节点目录，尝试标注出口 IP 类型，并在用户选定节点后启动一条 OpenVPN 隧道和一个带认证的 SOCKS5 TCP 代理。

## 当前版本范围

- 单条活动 VPN 隧道，单个 SOCKS5 端口。还没有并行出口池。
- SOCKS5 支持 TCP CONNECT，明确拒绝 UDP ASSOCIATE。
- IP 类型显示为 residential（家宽住宅线索）、mobile（移动宽带）、hosting（机房）或 unknown（未知）。VPNGate 通常不提供家宽标签，第三方风险数据与 ASN 只能提供线索。普通 ISP ASN 被标为中等置信度住宅线索，无法证明具体线路属于家宽。
- “只允许家宽”仅接受当前分类为 residential 的节点。分类错误可能导致节点漏选或误选。
- 面板和 SOCKS5 默认绑定 127.0.0.1。远程管理建议使用 SSH 本地端口转发，例如 ssh -L 8787:127.0.0.1:8787 user@your-vps，然后访问 http://127.0.0.1:8787/。

## 运行要求

- Linux VPS，Python 3.10 或更高版本
- OpenVPN 2.x
- root 权限或等效的 TUN 与路由权限
- VPS 能访问 VPNGate 和 IP 信息数据源

项目的运行目标是 Linux VPS。Windows/macOS 仅可用于开发，不支持真实隧道运行。

## 启动

    sudo apt update && sudo apt install -y openvpn python3
    git clone <你的 ExitWeave 仓库地址>
    cd ExitWeave
    sudo python3 -m exitweave.main

手动运行且未设置 EXITWEAVE_ADMIN_TOKEN 时，程序会生成并打印一个管理令牌。生产部署建议设置固定令牌，程序只提示令牌已从环境变量加载，不会把它打印到服务日志。令牌可以控制节点刷新、隧道连接和断开，请妥善保管。

## VPS 部署准备

仓库提供了 systemd 单元模板和 VPS 预检脚本。先把仓库放到 /opt/ExitWeave，并执行：

    sudo python3 scripts/vps_preflight.py

脚本只读取系统信息，不会改路由或启动隧道。它会检查 Linux、root 权限、OpenVPN、TUN 设备和默认路由。看到当前默认出口与管理连接风险后，再进入手动测试。

生成环境文件和高熵令牌：

    sudo install -d -m 700 /etc/exitweave
    TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
    printf 'EXITWEAVE_ADMIN_TOKEN=%s\nEXITWEAVE_UI_HOST=127.0.0.1\n' "$TOKEN" | sudo tee /etc/exitweave/exitweave.env >/dev/null
    sudo chmod 600 /etc/exitweave/exitweave.env

安装并启动服务：

    sudo install -m 644 deploy/exitweave.service /etc/systemd/system/exitweave.service
    sudo systemctl daemon-reload
    sudo systemctl start exitweave
    sudo systemctl status exitweave

首次测试不要马上设置开机自启。确认隧道连接、VPS 默认路由、SSH 和其他服务都正常后，再执行 sudo systemctl enable exitweave。若测试有异常，执行 sudo systemctl stop exitweave；若 OpenVPN 退出后路由没有恢复，请通过 VPS 控制台按测试前记录恢复原路由。

令牌写在 VPS 的 root-only 环境文件中。通过安全方式从该文件取出令牌并登录面板，避免将其复制进共享终端记录。访问面板仍建议使用 SSH 本地端口转发。

初次测试请先确保有 VPS 控制台或其他带外恢复入口。OpenVPN 当前会接受服务器推送的路由，可能改变 VPS 默认路由并中断 SSH。先运行预检，再手动连接一个节点并观察路由、SSH、DNS 和 SOCKS5 流量。若 SSH 中断，通过 VPS 控制台停止服务并恢复网络配置。

## 配置环境变量

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| EXITWEAVE_UI_HOST | 127.0.0.1 | 面板监听地址。保持回环并经 SSH 转发访问 |
| EXITWEAVE_UI_PORT | 8787 | 面板端口 |
| EXITWEAVE_ADMIN_TOKEN | 自动生成 | 固定管理令牌 |
| EXITWEAVE_PROXY_BASE_PORT | 20000 | SOCKS5 监听端口 |
| EXITWEAVE_FETCH_INTERVAL | 600 | 节点自动刷新间隔，单位秒 |
| EXITWEAVE_RESIDENTIAL_ONLY | 0 | 设置为 1 时默认只显示家宽分类节点 |
| VPNGATE_API_HTTPS_URL | VPNGate iPhone API | 节点 API 地址 |
| VPNGATE_MIRROR_HTTPS_URL | 空 | 可选 HTTPS 镜像地址 |
| VPNGATE_DATA_DIR | vpngate_data | 可选 CSV 快照目录 |
| EXITWEAVE_OPENVPN_BIN | openvpn | OpenVPN 可执行文件 |

## 重要网络安全提示

当前隧道配置允许 VPNGate/OpenVPN 推送路由，从而把 VPS 主机默认出口切换到 VPN。该行为可能影响 VPS 上的其他服务和 SSH 会话，也可能在 OpenVPN 断开时造成流量路径变化。项目尚未实现独立网络命名空间、策略路由或 kill switch，因此不能视为具备防泄漏隔离能力。请先在可恢复的测试 VPS 上验证路由行为，并保留带外管理方式。

面板只通过管理令牌保护。不要把 EXITWEAVE_UI_HOST 改为 0.0.0.0 后直接暴露到公网。生成的 SOCKS5 用户名和密码只会在点击“显示凭据”后通过已认证 API 获取。

## 目录

    exitweave/config.py       环境变量与路径
    exitweave/nodes.py        VPNGate CSV、IP 类型线索、缓存
    exitweave/tunnel.py       单条 OpenVPN 隧道生命周期
    exitweave/socks.py        认证 SOCKS5 TCP CONNECT
    exitweave/manager.py      状态与出口协调
    exitweave/web.py          标准库 HTTP API
    exitweave/main.py         启动入口与信号清理
    exitweave/web/            中文管理界面
    tests/                    标准库单元与协议测试
    deploy/                    systemd 单元模板
    scripts/                   VPS 只读预检工具

## 本地测试

    python3 -m unittest discover -s tests -v
    python3 -m compileall -q exitweave tests

