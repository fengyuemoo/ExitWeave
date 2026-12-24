# 节点出站检查 v6

基于 v5，仅替换 exitweave/tunnel.py。OpenVPN 握手完成后，通过配置的隧道网卡并行尝试连接三个 IPv4 TCP 443 地址。全部失败时拒绝该出口，已有的后台切换任务会尝试恢复原出口。

探测只检查 TCP 可达性，不能保证 DNS、特定网站、VLESS 或后续持续可用。目标地址不可达也可能造成误判。原出口无法恢复时仍需手动选择其他节点。

部署时先备份 VPS 上的 exitweave/tunnel.py，再覆盖该文件。通过独立的 VPS 控制台或 SSH 连接执行：

    sudo systemctl restart exitweave

重启后需重新连接节点并更新客户端当前配置。若使用 GitHub 面板更新，先将文件合入源仓库并应用更新。

本次未在实际 VPS 验证。
