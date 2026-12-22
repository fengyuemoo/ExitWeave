import base64
import unittest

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


if __name__ == "__main__":
    unittest.main()
