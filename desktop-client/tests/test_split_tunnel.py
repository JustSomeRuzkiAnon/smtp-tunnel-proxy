import re
import unittest

from split_tunnel import SplitRule, SplitSettings, sing_box_config


class SplitSettingsTests(unittest.TestCase):
    def setUp(self):
        self.settings = SplitSettings.parse({
            "enabled": True,
            "default": "direct",
            "destinations": [
                {"kind": "ip", "target": "192.0.2.42", "action": "direct"},
                {"kind": "domain", "target": "Example.COM.", "subdomains": True,
                 "action": "tunnel"},
            ],
            "programs": [
                {"kind": "exe", "target": r"D:\Games [new]\helper.exe", "action": "direct"},
                {"kind": "folder", "target": "D:/Games [new]/", "action": "tunnel"},
            ],
        })

    def test_legacy_default_and_roundtrip(self):
        self.assertFalse(SplitSettings.parse(None).enabled)
        self.assertEqual(self.settings, SplitSettings.parse(self.settings.to_dict()))

    def test_conflicts_compile_in_required_order(self):
        route = sing_box_config(self.settings, "127.0.0.1", 1080, "192.0.2.1")["route"]
        rules = [rule for rule in route["rules"] if rule["action"] == "route"]
        self.assertEqual(rules[0]["ip_cidr"], ["192.0.2.42/32"])
        self.assertEqual(rules[1]["domain"], ["example.com"])
        self.assertEqual(rules[1]["domain_suffix"], [".example.com"])
        self.assertEqual([rule["outbound"] for rule in rules],
                         ["direct", "tunnel", "direct", "tunnel"])
        self.assertEqual(route["final"], "direct")

    def test_sniff_keeps_dns_and_domain_matching(self):
        rules = sing_box_config(self.settings, "127.0.0.1", 1080, "192.0.2.1")["route"]["rules"]
        self.assertEqual(rules[0], {"action": "sniff", "sniffer": ["dns", "tls", "http", "quic"]})

    def test_rejects_unavailable_direct_ipv6_before_sniffing(self):
        settings = SplitSettings.parse({
            "default": "direct",
            "destinations": [
                {"kind": "domain", "target": "direct.example", "action": "direct"},
                {"kind": "ip", "target": "2001:db8::1", "action": "direct"},
            ],
            "programs": [{"kind": "exe_name", "target": "relay.exe", "action": "tunnel"}],
        })
        config = sing_box_config(settings, "127.0.0.1", 1080, "192.0.2.1")
        explicit, default, sniff = config["route"]["rules"][:3]
        self.assertEqual(explicit["rules"], [
            {"ip_cidr": ["2000::/3"]},
            {"default_interface_address": ["2000::/3"], "invert": True},
            {"ip_cidr": ["2001:db8::1/128"]},
        ])
        exception = default["rules"][-1]
        self.assertTrue(exception["invert"])
        self.assertIn("process_path_regex", exception["rules"][0])
        self.assertEqual([explicit["action"], default["action"], sniff["action"]],
                         ["reject", "reject", "sniff"])
        self.assertEqual(config["dns"]["final"], "dns-direct")

    def test_folder_boundaries_and_specific_file(self):
        file_rule, folder_rule = self.settings.programs
        folder = re.compile(folder_rule.route()["process_path_regex"][0])
        exe = re.compile(file_rule.route()["process_path_regex"][0])
        self.assertIsNotNone(folder.match(r"d:\GAMES [NEW]\app.exe"))
        self.assertIsNotNone(folder.match(r"D:\Games [new]\New\added.EXE"))
        self.assertIsNone(folder.match(r"D:\Games [new]Backup\app.exe"))
        self.assertIsNone(folder.match(r"D:\Games [new]\app.exe.bak"))
        self.assertIsNotNone(exe.match(r"d:\games [new]\HELPER.EXE"))
        self.assertIsNone(exe.match(r"D:\Games [new]\Sub\helper.exe"))

    def test_exe_name_matches_in_any_folder(self):
        settings = SplitSettings.parse({
            "programs": [{"kind": "exe_name", "target": " Game [VR].exe ", "action": "tunnel"}],
        })
        self.assertEqual(settings, SplitSettings.parse(settings.to_dict()))
        rule = settings.programs[0].route()
        self.assertEqual(rule["outbound"], "tunnel")
        matcher = re.compile(rule["process_path_regex"][0])
        self.assertIsNotNone(matcher.search(r"D:\Games\Game [VR].exe"))
        self.assertIsNotNone(matcher.search(r"C:\Other\GAME [vr].EXE"))
        self.assertIsNone(matcher.search(r"D:\Games\Other Game [VR].exe"))
        self.assertIsNone(matcher.search(r"D:\Game [VR].exe\Launcher.exe"))

    def test_detects_rule_kind_from_target(self):
        for group, target, kind, normalized in (
            ("programs", " Firefox.EXE ", "exe_name", "Firefox.EXE"),
            ("programs", "D:/Games/game.exe", "exe", r"D:\Games\game.exe"),
            ("programs", r"D:\Games", "folder", r"D:\Games"),
            ("programs", "D:/Games/game.exe/", "folder", r"D:\Games\game.exe"),
            ("programs", r"\\server\share\Tools", "folder", r"\\server\share\Tools"),
            ("destinations", "Example.COM.", "domain", "example.com"),
            ("destinations", "192.0.2.12/24", "ip", "192.0.2.0/24"),
            ("destinations", "2001:db8::2", "ip", "2001:db8::2/128"),
        ):
            with self.subTest(target=target):
                rule = SplitRule.from_target(target, group, "direct", subdomains=True)
                self.assertEqual((rule.kind, rule.target), (kind, normalized))
                self.assertEqual(rule.subdomains, kind == "domain")

    def test_auto_detection_rejects_invalid_inputs(self):
        for group, target in (
            ("programs", "game"),
            ("programs", r"D:game.exe"),
            ("programs", r"Games\game.exe"),
            ("destinations", "192.0.2.999"),
            ("destinations", "10.0.0.0/33"),
            ("destinations", "https://example.com"),
        ):
            with self.subTest(target=target), self.assertRaises(ValueError):
                SplitRule.from_target(target, group, "direct")

    def test_invalid_targets(self):
        for kind, target, group in (
            ("domain", "https://example.com/a", "destinations"),
            ("ip", "192.0.2.2/99", "destinations"),
            ("folder", r"Games\sub", "programs"),
            ("exe", r"D:game.exe", "programs"),
            ("exe_name", r"D:\Games\game.exe", "programs"),
            ("exe_name", "Games/game.exe", "programs"),
            ("exe_name", "game", "programs"),
            ("exe_name", "*.exe", "programs"),
        ):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                SplitSettings.parse({group: [
                    {"kind": kind, "target": target, "action": "direct"}
                ]})


if __name__ == "__main__":
    unittest.main()
