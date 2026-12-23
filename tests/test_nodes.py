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
