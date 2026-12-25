# ExitWeave · 出口编织

ExitWeave 是一个 Linux VPS 项目。它读取 VPNGate 节点目录，尝试标注出口 IP 类型，并在用户选定节点后启动 OpenVPN 隧道、SOCKS5，以及可选的 VLESS、VMess、Trojan 和客户端订阅。

## 当前版本范围

- 最多 10 个出口槽位并行（面板可设置启用 1-10 个并持久化）。每槽位独立 OpenVPN 隧道（tun0-tun9，route-nopull 不接管主机默认路由）与独立 SOCKS5 端口：槽位1=20000，槽位2-10=21002-21010。sing-box 提供 VLESS（20001）、VMess（20002）、Trojan（20003）的 WebSocket + TLS 入口，同端口多用户、按槽位路由到各自隧道。订阅链接里每已连接槽位一条 VLESS 节点（名称含槽位/国家/IP），指纹浏览器不同窗口可用不同槽位 SOCKS5。槽位断连时看门狗自动用预备出口顶替该槽位（手动断开除外）。
- SOCKS5 支持 TCP CONNECT，明确拒绝 UDP ASSOCIATE。
- IP 类型显示为 residential（家宽住宅线索）、mobile（移动宽带）、hosting（机房）或 unknown（未知）。VPNGate 通常不提供家宽标签，第三方风险数据与 ASN 只能提供线索。普通 ISP ASN 被标为中等置信度住宅线索，无法证明具体线路属于家宽。
- “只允许家宽”仅接受当前分类为 residential 的节点。分类错误可能导致节点漏选或误选。
- 面板由 Linux VPS 运行。SOCKS5 默认只绑定 VPS 回环地址，需在面板中明确开启远程访问后才绑定外部接口。来源 IP 限制是可选高级设置。

## 运行要求

- Linux VPS，Python 3.10 或更高版本
- OpenVPN 2.x
- root 权限或等效的 TUN 与路由权限
- VPS 能访问 VPNGate 和 IP 信息数据源

项目的运行目标是 Linux VPS。Windows/macOS 仅可用于开发，不支持真实隧道运行。

## Ubuntu/Debian 一键安装

推荐在 Ubuntu/Debian VPS 上使用仓库根目录的 **install.sh**。脚本会安装依赖、克隆仓库或快进更新 `/opt/ExitWeave`、运行只读预检、创建仅 root 可读的管理令牌文件，并启用和启动 systemd 服务。它不会连接 VPN 节点。首次运行前请确认 `/opt/ExitWeave` 没有不相关文件，并确保 VPS 带外控制台可用。

    curl -fsSL https://raw.githubusercontent.com/fengyuemoo/ExitWeave/main/install.sh -o exitweave-install.sh && sudo bash exitweave-install.sh

安装脚本会将面板绑定到 `*:8787`，并在部署结束时显示管理地址和随机管理令牌。请先在 VPS 服务商的防火墙、安全组或网络访问控制中允许 TCP `8787` 入站，来源建议限制为你当前的公网 IP（IPv4 使用 `你的公网IP/32`），避免向所有地址开放。之后在浏览器打开安装脚本输出的地址并输入令牌。

要使用 SOCKS5，在面板“设置 → 远程代理”打开远程访问，填写 VPS 公网 IP 或域名并保存。来源 IP 限制默认关闭，可在高级设置打开。保存后当前隧道会断开，需要重新连接节点。还需在 VPS 服务商防火墙允许对应 SOCKS5 TCP 端口（槽位1=20000，槽位2-10=21002-21010）。建议把防火墙来源限制为你自己的公网 IP。面板不会替你修改 Lightsail 防火墙。

SOCKS5 用户名和密码会在面板中生成并显示。SOCKS5 本身不加密认证信息和代理数据，请仅在可信网络使用。不要把完整连接地址发给他人。

## 设置域名并启用 VLESS、VMess、Trojan

首次启用协议功能前，请在 VPS 重新运行上面的安装命令。安装脚本会安装 sing-box 和 certbot。然后按以下顺序操作：

1. 在域名服务商添加 A 记录，把域名指向 VPS 公网 IPv4，并等待解析生效。
2. 在 Lightsail 防火墙允许 TCP 80、443、20001、20002、20003。80 用来申请证书，443 提供订阅，后三个端口分别提供 VLESS、VMess、Trojan。
3. 面板打开“设置 → 远程代理”，填写域名，点“保存域名”，再点“申请 HTTPS 证书”。
4. 连接 VPNGate 节点，然后点“显示凭据”，复制协议链接或订阅链接，导入支持对应协议的客户端。

你现在已有域名但还没设置解析，先做第 1 步即可：登录购买域名的网站，找到 DNS/解析设置，新增一条 A 记录。主机记录填你准备给代理用的子域名前缀（例如 proxy），记录值填 Lightsail 实例的公网 IPv4。保存后等它生效，再回面板填写完整域名（例如 proxy.example.com）。不要把 DNS 记录值填成 VPN 节点显示的出口 IP，应该填 VPS 自己的公网 IP。

订阅链接相当于密码，不要公开分享。协议入口和订阅使用 TLS。SOCKS5 仍然没有加密。在同一服务运行期间更换 VPN 节点，会保留 VLESS、VMess、Trojan 凭据和订阅令牌，并在新隧道建立后重启 sing-box。切换失败或 OpenVPN 进程意外退出后，继续选择其他节点也会复用最近的协议凭据。没有可用出口期间协议服务停止，订阅暂不可用，但不会因此丢失运行期保留的令牌。切换会中断现有连接，客户端需重连，但无需重新导入这些协议配置。SOCKS5 用户名和密码仍会重新生成。手动断开、修改远程代理策略或服务重启后再次连接会重新生成凭据。

当前面板通过 HTTP 提供服务，没有 TLS 加密。管理令牌和面板流量在公网传输时可能被观察或篡改。请只在可信网络访问，并尽量限制安全组来源；需要公网长期使用时，建议在面板前配置 HTTPS 反向代理。管理令牌也保存在 VPS 的 `/etc/exitweave/exitweave.env`，权限仅 root 可读。安装脚本会在终端显示令牌，请妥善保存，不要分享或上传到仓库。

## 在面板中检查更新

登录面板后，点击右上角“工具”，选择“版本更新”，再点击“检查更新”。ExitWeave 会读取 GitHub main 分支的最新提交，并显示当前提交、最新提交和提交说明。检查更新不会修改 VPS。

连接日志也位于右上角“工具”菜单中。打开后可以查看 ExitWeave 事件、隧道状态和最近的 OpenVPN 输出。日志保存在内存中，服务重启后会清空。

如果发现新提交，可以点击“立即更新”。服务会在 VPS 上启动独立的更新任务，执行安全的 Git 快进更新并重启 ExitWeave。更新期间面板会短暂无法访问，成功后页面会自动重新加载。活动中的 VPN 隧道和 SOCKS5 出口会在服务重启时断开。更新要求 /opt/ExitWeave 仍是安装脚本创建的 Git 仓库，并且没有本地未提交修改。

更新任务会在拉取、安装和重启阶段保存状态。服务重新启动后，面板会继续显示成功或失败结果。当前在线更新只处理 Python、网页和其他仓库代码，并要求目标版本没有修改 deploy/exitweave.service。如果更新失败，面板会显示原因，代码不会在快进前修改。当前版本没有自动回滚功能，服务重启失败时请通过 VPS 控制台查看日志并恢复到可用提交。如果未来版本增加系统软件依赖或修改 systemd 服务配置，仍应在 VPS 中重新运行仓库提供的安装命令。

新功能首次加入仓库后，需要先在 VPS 中重新运行一次安装命令，让现有部署获得在线更新功能。之后符合上述条件的代码更新可以直接从面板执行。

## 手动预检参考

如果要在安装前单独查看 VPS 环境，可以在已克隆的项目目录运行：

    sudo python3 scripts/vps_preflight.py

该脚本只读取系统信息，不启动 VPN，也不修改路由。

## 配置环境变量

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| EXITWEAVE_UI_HOST | 127.0.0.1 | 面板监听地址。安装脚本配置为 0.0.0.0，以便从浏览器直连 VPS |
| EXITWEAVE_UI_PORT | 8787 | 面板端口 |
| EXITWEAVE_ADMIN_TOKEN | 自动生成 | 固定管理令牌 |
| EXITWEAVE_PROXY_BASE_PORT | 20000 | SOCKS5 监听端口 |
| EXITWEAVE_PROXY_PORT_MAX | 60000 | SOCKS5 端口上限 |
| EXITWEAVE_VLESS_PORT | 20001 | VLESS 监听端口 |
| EXITWEAVE_VMESS_PORT | 20002 | VMess 监听端口 |
| EXITWEAVE_TROJAN_PORT | 20003 | Trojan 监听端口 |
| EXITWEAVE_SUBSCRIPTION_PORT | 443 | HTTPS 订阅端口 |
| EXITWEAVE_FETCH_INTERVAL | 600 | 节点自动刷新间隔，单位秒 |
| EXITWEAVE_RESIDENTIAL_ONLY | 0 | 设置为 1 时默认只显示家宽分类节点 |
| VPNGATE_API_HTTPS_URL | VPNGate iPhone API | 节点 API 地址 |
| VPNGATE_MIRROR_HTTPS_URL | 空 | 可选 HTTPS 镜像地址 |
| VPNGATE_DATA_DIR | vpngate_data | 可选 CSV 快照目录 |
| EXITWEAVE_OPENVPN_BIN | openvpn | OpenVPN 可执行文件 |

## 重要网络安全提示

隧道使用 route-nopull，不接管 VPS 主机默认路由；代理流量按槽位绑定 tun 设备出站。每次点击连接前，ExitWeave 会重新读取当前 IPv4 出口网卡、地址、网段和网关，并建立源地址策略路由，让使用该 IPv4 地址的 VPS 管理流量继续走原网络。路由验证失败时会取消 VPN 连接。它适用于常见的单 IPv4 出口 Ubuntu/Debian VPS，可以适应网卡名、私网地址、网段或网关变化，不要求手工把这些值写入项目配置。

这项管理路由保护不能保证 VPN 节点自身可用，也不等于完整的网络隔离或 kill switch。VPS 上其他服务如果通过不同源地址发起流量，仍可能跟随 VPN 路由。当前保护只处理 IPv4 单出口场景，不接管 IPv6、多出口策略路由或用户自定义策略。连接前应断开其他 VPN，并保留 VPS 控制台等带外恢复入口。路由表 18787 和规则优先级 100 由该功能保留，如果系统已有冲突规则，连接会停止并显示错误。

如果之前按旧版排障步骤创建了 /etc/systemd/system/exitweave.service.d/management-route.conf，它包含写死的网卡和 IP。升级代码后需先检查这个文件，确认只包含旧版 ExitWeave 路由命令，再将它移走或删除，然后运行 sudo systemctl daemon-reload && sudo systemctl restart exitweave。新版本会在每次连接时按 VPS 当前网络自动重建路由，在线代码更新本身不会改写 systemd drop-in。

安装脚本会让管理面板监听公网接口，访问控制依赖管理令牌和 VPS 防火墙。HTTP 面板没有 TLS 加密，安全组应尽量只允许你的公网 IP 访问。SOCKS5 默认仍只监听 VPS 本机回环地址。开启远程访问后，它会绑定 IPv4 外部接口，并要求正确的 SOCKS5 用户名和密码。来源 IP 限制默认关闭，可在面板高级设置中开启。开启后只接受配置中允许的来源网段。不要将来源配置为 `0.0.0.0/0`。这项应用层限制不能替代服务商防火墙规则。生成的 SOCKS5 用户名和密码只会在点击“显示凭据”后通过已认证 API 获取。

## 目录

    exitweave/config.py       环境变量与路径
    exitweave/nodes.py        VPNGate CSV、IP 类型线索、缓存
    exitweave/tunnel.py       每槽位 OpenVPN 隧道生命周期
    exitweave/socks.py        认证 SOCKS5 TCP CONNECT
    exitweave/manager.py      状态与出口协调
    exitweave/web.py          标准库 HTTP API
    exitweave/main.py         启动入口与信号清理
    exitweave/web/            中文管理界面
    tests/                    标准库单元与协议测试
    deploy/                    systemd 单元模板
    exitweave/management_route.py 连接前自动保护 VPS 管理流量路由
    scripts/                   VPS 只读预检工具

## 本地测试

    python3 -m unittest discover -s tests -v
    python3 -m compileall -q exitweave tests

## 安装时设置面板地址和终端找回信息

一键安装过程中会询问面板域名。填写已经解析到 VPS 的域名后，安装结束会显示该域名的面板地址。没有域名时直接按回车，安装结束会显示 VPS 公网 IPv4 的面板地址。面板当前仍使用 HTTP。

忘记面板地址或管理令牌时，在 VPS 终端运行 sudo exitweave-info。这个命令会读取 /etc/exitweave/exitweave.env。如果当前 VPN 节点已连接，它还会显示当前 SOCKS5 地址、用户名和密码。断开节点或重启服务后，旧的 SOCKS5 凭据会失效。

SOCKS5 和 sing-box 的代理出站会按槽位绑定到 tun0-tun9，并限制 SOCKS5 目标为 IPv4，以避免代理流量绕过 VPN 或从 VPS 原生 IPv6 出口泄漏。

OpenVPN 自动重连可能关闭并重建同名 tun0。ExitWeave 会将重连期间的隧道标记为连接中，保留活动协议凭据，并在新一轮握手完成后由后台恢复 sing-box，不需要保持面板打开。恢复会中断已有协议连接，客户端需重连。协议启动失败会在事件日志中提示，并间隔至少 5 秒重试。普通 TLS 密钥更新不会触发该恢复流程。



> AAAA note: panel listens dual-stack; if your proxy node IPv6 egress is broken, remove AAAA or add direct rule for panel domain.
