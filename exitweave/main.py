"""ExitWeave 命令行入口。"""

from __future__ import annotations

import secrets
import signal
import sys
import threading

from . import config
from .manager import ExitWeaveManager
from .web import SubscriptionHTTPServer, serve


def main() -> int:
    token = config.ADMIN_TOKEN or secrets.token_urlsafe(32)
    manager = ExitWeaveManager()
    subscription_server = SubscriptionHTTPServer(manager, token)
    manager.subscription_server = subscription_server
    try:
        server = serve(manager, token)
    except OSError as exc:
        print(f"无法启动管理面板：{exc}", file=sys.stderr)
        return 1

    stopped = threading.Event()

    def stop_server(signum: int, frame: object) -> None:
        if not stopped.is_set():
            stopped.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, stop_server)
    signal.signal(signal.SIGTERM, stop_server)
    print("ExitWeave 已启动")
    if config.UI_HOST in ("0.0.0.0", "::"):
        print(f"管理面板监听：http://{config.UI_HOST}:{config.UI_PORT}/（安装脚本会输出公网访问地址）")
    else:
        print(f"管理面板：http://{config.UI_HOST}:{config.UI_PORT}/")
    if config.ADMIN_TOKEN:
        print("管理令牌：已从 EXITWEAVE_ADMIN_TOKEN 环境变量加载，不会写入服务日志。")
    else:
        print(f"管理令牌：{token}")
    if config.UI_HOST in ("0.0.0.0", "::"):
        print("面板正在公网接口监听。HTTP 没有 TLS 加密，请限制防火墙来源并勿在不可信网络输入令牌。")
    else:
        print("远程管理可通过 SSH 本地端口转发访问。令牌请勿分享。")
    manager.start()
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        subscription_server.close()
        manager.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
