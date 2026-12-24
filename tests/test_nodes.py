import base64
from pathlib import Path
import unittest
from unittest.mock import patch

from exitweave import nodes
from exitweave.nodes import classify_ip_type, decode_config, parse_ip_report, parse_remote, parse_vpngate_rows, public_ip, row_to_node


class NodeParsingTests(unittest.TestCase):
    def test_parse_vpngate_header_and_csv(self):
        rows = parse_vpngate_rows("*vpn_servers\n#HostName,IP,CountryLong,CountryShort\nalpha,8.8.8.8,Japan,JP\n")
        self.assertEqual(rows[0]["#HostName"], "alpha")

    def test_decode_and_parse_remote(self):
        config = "client\nproto tcp\nremote 198.51.100.4 443 tcp\n"
        self.assertEqual(decode_config(base64.b64encode(config.encode()).decode()), config)
        self.assertEqual(parse_remote(config), ("198.51.100.4", 443, "tcp"))

    def test_row_mapping(self):
        node = row_to_node({"#HostName": "alpha", "IP": "8.8.8.8", "CountryLong": "Japan", "CountryShort": "JP"}, "remote 8.8.8.8 1194 udp")
        self.assertEqual(node["country"], "日本")
        self.assertEqual(node["ip_type"], "unknown")
        self.assertEqual(node["remote_port"], 1194)

    def test_public_ip_validation(self):
        self.assertEqual(public_ip("8.8.8.8"), "8.8.8.8")
        for value in ("127.0.0.1", "10.0.0.1", "not an IP", "224.0.0.1"):
            self.assertEqual(public_ip(value), "")

    def test_matching_report_marks_datacenter(self):
        data = {"ip": "8.8.8.8", "company": {"name": "Example Cloud"}, "asn": {"asn": 123}, "is_datacenter": True}
        self.assertEqual(parse_ip_report("8.8.8.8", data, "ipapi.is")["ip_type"], "hosting")
        self.assertFalse(parse_ip_report("1.1.1.1", data, "ipapi.is"))

    def test_isp_alone_does_not_prove_residential(self):
        self.assertEqual(classify_ip_type({"isp": "Example ISP"})[0], "unknown")

    def test_remote_node_source_uses_management_source_address(self):
        config_text = "client\nremote 198.51.100.4 1194 udp\n"
        encoded = base64.b64encode(config_text.encode()).decode()
        body = (
            "*vpn_servers\n"
            "#HostName,IP,CountryLong,CountryShort,OpenVPN_ConfigData_Base64\n"
            f"alpha,198.51.100.4,Japan,JP,{encoded}\n"
        ).encode()

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _limit):
                return body

        with (
            patch.object(nodes.config, "VPNGATE_DATA_DIR", Path("Z:/missing-vpngate-data")),
            patch.object(nodes.config, "VPNGATE_MIRROR_HTTPS_URL", None),
            patch.object(nodes.config, "VPNGATE_API_HTTPS_URL", "https://example.invalid/api"),
            patch.object(nodes, "management_source", return_value="172.26.0.92"),
            patch.object(nodes, "_urlopen", return_value=Response()) as open_url,
        ):
            found = nodes.fetch_candidates()

        self.assertEqual(len(found), 1)
        self.assertEqual(open_url.call_args.kwargs["source_address"], "172.26.0.92")

    def test_empty_node_source_is_logged_with_source_name(self):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, _limit):
                return b"*vpn_servers\n#HostName,IP\n"

        with (
            patch.object(nodes.config, "VPNGATE_DATA_DIR", Path("Z:/missing-vpngate-data")),
            patch.object(nodes.config, "VPNGATE_MIRROR_HTTPS_URL", None),
            patch.object(nodes.config, "VPNGATE_API_HTTPS_URL", "https://example.invalid/api"),
            patch.object(nodes, "management_source", return_value=None),
            patch.object(nodes, "_urlopen", return_value=Response()),
            self.assertLogs(nodes.logger, level="WARNING") as captured,
        ):
            self.assertEqual(nodes.fetch_candidates(), [])

        self.assertIn("https://example.invalid/api", captured.output[0])

    def test_bound_https_handler_uses_supported_ssl_options(self):
        handler = nodes._BoundHTTPSHandler("172.26.0.92")
        with patch.object(handler, "do_open", return_value="ok") as do_open:
            self.assertEqual(handler.https_open(object()), "ok")

        self.assertIs(do_open.call_args.kwargs["context"], handler.context)
        self.assertNotIn("check_hostname", do_open.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()


class NodePoolAndRiskTests(unittest.TestCase):
    def _node(self, node_id, **extra):
        base = {"id": node_id, "hostname": node_id, "ip": "8.8.8.8",
                "ip_type": "unknown", "config": "remote 8.8.8.8 1194 udp"}
        base.update(extra)
        return base

    def test_merge_pool_accumulates_and_expires(self):
        now = 1_000_000.0
        existing = [self._node("old-us", last_seen=now - 3600, ip_type="residential"),
                    self._node("expired", last_seen=now - 25 * 3600)]
        found = [self._node("old-us"), self._node("new-fr")]
        pool = nodes.merge_node_pool(existing, found, now=now)
        ids = {n["id"] for n in pool}
        self.assertEqual(ids, {"old-us", "new-fr"})
        refreshed = next(n for n in pool if n["id"] == "old-us")
        self.assertEqual(refreshed["ip_type"], "residential")  # 分类保留
        self.assertEqual(refreshed["last_seen"], now)

    def test_fetch_merges_all_sources_and_survives_failure(self):
        import tempfile
        cfg = base64.b64encode(b"remote 8.8.8.8 1194 udp").decode()
        header = "*vpn_servers\n#HostName,IP,CountryLong,CountryShort,OpenVPN_ConfigData_Base64\n"
        local_csv = header + f"alpha,8.8.8.8,Japan,JP,{cfg}\n"
        api_csv = (header + f"alpha,8.8.8.8,Japan,JP,{cfg}\n"
                   f"beta,8.8.4.4,France,FR,{cfg}\n").encode()

        class Response:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, _limit): return api_csv

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "nodes.csv").write_text(local_csv)
            with (
                patch.object(nodes.config, "VPNGATE_DATA_DIR", Path(tmp)),
                patch.object(nodes.config, "VPNGATE_MIRROR_HTTPS_URL", "https://mirror.invalid/x"),
                patch.object(nodes.config, "VPNGATE_API_HTTPS_URL", "https://api.invalid/x"),
                patch.object(nodes, "management_source", return_value=None),
                patch.object(nodes, "_urlopen",
                             side_effect=[OSError("mirror down"), Response()]),
            ):
                found = nodes.fetch_candidates()
        self.assertEqual({n["hostname"] for n in found}, {"alpha", "beta"})

    def test_cross_check_datacenter_wins_over_residential(self):
        reports = [
            {"ip_type": "unknown", "owner": "ISP", "asn": "123", "is_proxy": False,
             "is_vpn": False, "is_tor": False, "is_datacenter": False, "is_mobile": False,
             "risk_score": 10, "ip_type_sources": ["ipquery.io"]},
            {"ip_type": "hosting", "owner": "Cloud", "asn": "123", "is_proxy": True,
             "is_vpn": False, "is_tor": False, "is_datacenter": True, "is_mobile": False,
             "risk_score": 80, "ip_type_sources": ["ipapi.is"]},
        ]
        merged = nodes.merge_ip_reports(reports)
        self.assertEqual(merged["ip_type"], "hosting")
        self.assertTrue(merged["is_proxy"])
        self.assertEqual(merged["risk_score"], 80)
        self.assertEqual(merged["ip_type_sources"], ["ipquery.io", "ipapi.is"])

    def test_parse_report_captures_risk_signals(self):
        data = {"ip": "8.8.8.8", "company": {"name": "Example ISP", "type": "isp"},
                "asn": {"asn": 123}, "is_proxy": True, "is_vpn": True, "is_tor": False}
        report = nodes.parse_ip_report("8.8.8.8", data, "ipapi.is")
        self.assertTrue(report["is_proxy"])
        self.assertTrue(report["is_vpn"])
        self.assertEqual(report["company_type"], "isp")
        data2 = {"ip": "8.8.8.8", "isp": {"org": "Example", "asn": "AS123"},
                 "risk": {"is_datacenter": False, "is_proxy": False, "risk_score": 90}}
        self.assertEqual(nodes.parse_ip_report("8.8.8.8", data2, "ipquery.io")["risk_score"], 90)

    def test_compute_risk_sessions_and_flags(self):
        level, reasons = nodes.compute_risk(
            {"ip_type": "residential", "num_vpn_sessions": 40, "total_users": 20000})
        self.assertEqual(level, "high")
        self.assertIn("many_sessions", reasons)
        level, _ = nodes.compute_risk({"ip_type": "residential", "num_vpn_sessions": 1})
        self.assertEqual(level, "low")
        level, _ = nodes.compute_risk({"ip_type": "unknown"})
        self.assertEqual(level, "unknown")

    def test_residential_filter_excludes_high_risk(self):
        pool = [self._node("safe", ip_type="residential", risk_level="low"),
                self._node("risky", ip_type="residential", risk_level="high"),
                self._node("dc", ip_type="hosting", risk_level="low")]
        visible = nodes.filter_candidates(pool, True)
        self.assertEqual([n["id"] for n in visible], ["safe"])

    def test_enrich_residential_requires_isp_and_no_proxy_flag(self):
        clean = self._node("clean", asn="123")
        flagged = self._node("flagged", asn="123", ip="8.8.4.4", is_proxy=True)
        with (
            patch.object(nodes, "load_ip_cache", return_value={}),
            patch.object(nodes, "save_ip_cache"),
            patch.object(nodes, "query_public_ip", return_value={}),
            patch.object(nodes, "asn_category", return_value="isp"),
        ):
            nodes.enrich_ip_info([clean, flagged])
        self.assertEqual(clean["ip_type"], "residential")
        self.assertNotEqual(flagged["ip_type"], "residential")
        self.assertIn(flagged["risk_level"], {"medium", "high"})
