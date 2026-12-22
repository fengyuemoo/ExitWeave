from __future__ import annotations

import subprocess
import unittest
from unittest.mock import patch

from exitweave import management_route
from exitweave.tunnel import TunnelError, TunnelManager


class FakeIP:
    def __init__(self, *, route: str | None = None, address: str | None = None, rules: str = "", verified: str | None = None) -> None:
        self.route = route or "1.1.1.1 via 172.26.0.1 dev ens5 src 172.26.0.92 uid 0"
        self.address = address or "2: ens5 inet 172.26.0.92/20 brd 172.26.15.255 scope global dynamic ens5"
        self.rules = rules
        self.verified = verified or "1.1.1.1 from 172.26.0.92 via 172.26.0.1 dev ens5 table 18787 uid 0"
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str]) -> str:
        self.calls.append(args)
        if args == ["-4", "route", "get", "1.1.1.1"]:
            return self.route
        if args[:5] == ["-o", "-4", "addr", "show", "dev"]:
            return self.address
        if args == ["-4", "rule", "show"]:
            return self.rules
        if args[:4] == ["-4", "route", "get", "1.1.1.1"] and "from" in args:
            return self.verified
        return ""


class ManagementRouteTests(unittest.TestCase):
    def test_discovers_uplink(self) -> None:
        fake = FakeIP()
        self.assertEqual(management_route.discover_uplink(fake), ("ens5", "172.26.0.92", "172.26.0.1", "172.26.0.0/20"))

    @patch.object(management_route.shutil, "which", return_value="/usr/sbin/sysctl")
    @patch.object(management_route.subprocess, "run")
    def test_configures_route_and_rule(self, run_sysctl, _which) -> None:
        fake = FakeIP()
        result = management_route.configure(fake)
        self.assertEqual(result, ("ens5", "172.26.0.92", "172.26.0.1", "172.26.0.0/20"))
        self.assertIn(["-4", "rule", "add", "priority", "100", "from", "172.26.0.92/32", "table", "18787"], fake.calls)
        run_sysctl.assert_called_once_with(
            ["/usr/sbin/sysctl", "-w", "net/ipv4/conf/ens5/rp_filter=2"],
            check=True, capture_output=True, text=True, timeout=5,
        )

    @patch.object(management_route.shutil, "which", return_value="/usr/sbin/sysctl")
    @patch.object(management_route.subprocess, "run")
    def test_normalizes_bare_source_and_does_not_duplicate_rule(self, _run_sysctl, _which) -> None:
        fake = FakeIP(rules="0: from all lookup local\n100: from 172.26.0.92 lookup 18787")
        management_route.configure(fake)
        self.assertFalse(any(call[:4] == ["-4", "rule", "add", "priority"] for call in fake.calls))

    @patch.object(management_route.shutil, "which", return_value="/usr/sbin/sysctl")
    @patch.object(management_route.subprocess, "run")
    def test_replaces_stale_address_rule_in_reserved_table(self, _run_sysctl, _which) -> None:
        fake = FakeIP(rules="100: from 10.0.0.4/32 lookup 18787")
        management_route.configure(fake)
        self.assertIn(["-4", "rule", "del", "priority", "100", "from", "10.0.0.4/32", "table", "18787"], fake.calls)
        self.assertIn(["-4", "rule", "add", "priority", "100", "from", "172.26.0.92/32", "table", "18787"], fake.calls)

    def test_supports_changed_interface_and_subnet(self) -> None:
        fake = FakeIP(
            route="1.1.1.1 via 10.0.0.1 dev enp1s0 src 10.0.0.8 uid 0",
            address="3: enp1s0 inet 10.0.0.8/24 scope global enp1s0",
            verified="1.1.1.1 from 10.0.0.8 via 10.0.0.1 dev enp1s0 table 18787 uid 0",
        )
        self.assertEqual(management_route.discover_uplink(fake), ("enp1s0", "10.0.0.8", "10.0.0.1", "10.0.0.0/24"))

    def test_supports_point_to_point_address_and_off_subnet_gateway(self) -> None:
        fake = FakeIP(
            route="1.1.1.1 via 192.0.2.1 dev ens3 src 198.51.100.4 uid 0",
            address="2: ens3 inet 198.51.100.4/32 scope global ens3",
            verified="1.1.1.1 from 198.51.100.4 via 192.0.2.1 dev ens3 table 18787 uid 0",
        )
        self.assertEqual(management_route.discover_uplink(fake), ("ens3", "198.51.100.4", "192.0.2.1", "198.51.100.4/32"))

    @patch.object(management_route.shutil, "which", return_value="/usr/sbin/sysctl")
    @patch.object(management_route.subprocess, "run")
    def test_uses_onlink_for_off_subnet_gateway(self, _run_sysctl, _which) -> None:
        fake = FakeIP(
            route="1.1.1.1 via 192.0.2.1 dev ens3 src 198.51.100.4 uid 0",
            address="2: ens3 inet 198.51.100.4/32 scope global ens3",
            verified="1.1.1.1 from 198.51.100.4 via 192.0.2.1 dev ens3 table 18787 uid 0",
        )
        management_route.configure(fake)
        self.assertIn(["-4", "route", "replace", "table", "18787", "default", "via", "192.0.2.1", "onlink", "dev", "ens3", "src", "198.51.100.4"], fake.calls)

    def test_supports_no_gateway_route(self) -> None:
        fake = FakeIP(
            route="1.1.1.1 dev eth0 src 203.0.113.7 uid 0",
            address="2: eth0 inet 203.0.113.7/24 scope global eth0",
            verified="1.1.1.1 from 203.0.113.7 dev eth0 table 18787 uid 0",
        )
        self.assertEqual(management_route.discover_uplink(fake), ("eth0", "203.0.113.7", None, "203.0.113.0/24"))

    def test_refuses_when_priority_is_owned_by_another_table(self) -> None:
        fake = FakeIP(rules="100: from 172.26.0.92 lookup main")
        with self.assertRaisesRegex(RuntimeError, "已被其他路由表占用"):
            management_route.configure(fake)
        self.assertFalse(any(call[:3] == ["-4", "route", "replace"] for call in fake.calls))

    def test_refuses_to_remove_non_source_rule_from_reserved_table(self) -> None:
        fake = FakeIP(rules="100: from all lookup 18787")
        with self.assertRaisesRegex(RuntimeError, "非源地址规则"):
            management_route.configure(fake)

    def test_refuses_tunnel_as_uplink(self) -> None:
        fake = FakeIP(route="1.1.1.1 dev tun0 src 10.8.0.2 uid 0")
        with self.assertRaisesRegex(RuntimeError, "请先断开其他 VPN"):
            management_route.discover_uplink(fake)

    def test_refuses_extra_selector_in_reserved_table(self) -> None:
        fake = FakeIP(rules="100: from 172.26.0.92/32 fwmark 0x1 lookup 18787")
        with self.assertRaisesRegex(RuntimeError, "额外匹配条件"):
            management_route.configure(fake)

    @patch.object(management_route.shutil, "which", return_value="/usr/sbin/sysctl")
    @patch.object(management_route.subprocess, "run")
    def test_fails_closed_when_route_verification_fails(self, _run_sysctl, _which) -> None:
        fake = FakeIP(verified="1.1.1.1 via 172.26.0.1 dev ens5 table main")
        with self.assertRaisesRegex(RuntimeError, "管理流量验证失败"):
            management_route.configure(fake)

    def test_ip_timeout_is_bounded(self) -> None:
        with patch.object(management_route.shutil, "which", return_value="/sbin/ip"), patch.object(
            management_route.subprocess, "run", side_effect=subprocess.TimeoutExpired("ip", 5)
        ) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                management_route._run_ip(["-4", "route", "show"])
        self.assertEqual(run.call_args.kwargs["timeout"], 5)

    def test_route_protection_failure_prevents_openvpn_start(self) -> None:
        manager = TunnelManager()
        with patch.object(TunnelManager, "supported", return_value=(True, "")), patch(
            "exitweave.tunnel.configure_management_route", side_effect=RuntimeError("验证失败")
        ), patch("exitweave.tunnel.subprocess.Popen") as popen:
            with self.assertRaisesRegex(TunnelError, "已取消连接"):
                manager.connect({"config": "client"})
        popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
