"""Independent source-semantics regressions for Network State 0.0.6.

Expected behaviour is based on iproute2's print_addrinfo (ip/ipaddress.c),
print_ifa_flags (ip/ipaddress.c), and print_route (ip/iproute.c), not on
previous collector output. No GUI/PyQt installation is required.
"""
import unittest

from test_network_state_collector import MockRunner, module


class SourceSemantics006(unittest.TestCase):
    @staticmethod
    def collect(view, mapping):
        return module.acquire(view, runner=MockRunner(mapping), which=lambda _: "/usr/sbin/ip")

    @staticmethod
    def one_query(view, data):
        return SourceSemantics006.collect(view, {module.QUERIES[view][0]: data})

    def test_iproute2_point_to_point_local_and_remote_are_distinct(self):
        snap = self.one_query("addresses", [{"ifname": "ptp0", "ifindex": 3, "addr_info": [
            {"family": "inet", "local": "198.51.100.3", "address": "198.51.100.4", "prefixlen": 32},
        ]}])
        self.assertEqual(snap.state, "Collected")
        self.assertEqual(len(snap.records), 1)
        row = snap.records[0]
        self.assertEqual(row["address"], "198.51.100.3")
        self.assertEqual(row["_peer"], "198.51.100.4")
        self.assertEqual(row["_raw"]["address"], "198.51.100.4")
        self.assertNotIn("peer", row["_raw"], "Must not fabricate a raw JSON field")
        self.assertTrue(any("iproute2 'address'" in n for n in row["_notes"]))

    def test_no_peer_if_address_is_same_as_local(self):
        snap = self.one_query("addresses", [{"ifname": "eth0", "addr_info": [
            {"family": "inet", "local": "192.0.2.2", "address": "192.0.2.2", "prefixlen": 24},
        ]}])
        self.assertEqual(snap.state, "Collected")
        self.assertIsNone(snap.records[0]["_peer"])

    def test_address_only_does_not_establish_local(self):
        snap = self.one_query("addresses", [{"ifname": "ptp0", "addr_info": [
            {"family": "inet", "address": "198.51.100.4", "prefixlen": 32},
            {"family": "inet", "local": "198.51.100.3", "address": "198.51.100.4", "prefixlen": 32},
        ]}])
        self.assertEqual(snap.state, "Partial")
        self.assertEqual(len(snap.records), 1)
        self.assertEqual(snap.records[0]["address"], "198.51.100.3")

    def test_conflicting_peer_attributes_and_bad_peer_rejected(self):
        snap = self.one_query("addresses", [{"ifname": "ptp0", "addr_info": [
            {"family": "inet", "local": "198.51.100.3", "address": "198.51.100.4", "peer": "198.51.100.5", "prefixlen": 32},
            {"family": "inet", "local": "198.51.100.3", "address": "not-ip", "prefixlen": 32},
            {"family": "inet", "local": "198.51.100.3", "peer": "198.51.100.4", "prefixlen": 32},
        ]}])
        self.assertEqual(snap.state, "Partial")
        self.assertEqual(len(snap.errors), 2)
        self.assertEqual(len(snap.records), 1)
        self.assertEqual(snap.records[0]["_peer"], "198.51.100.4")

    def test_boolean_address_flags_are_reported_not_assumed(self):
        snap = self.one_query("addresses", [{"ifname": "eth0", "addr_info": [
            {"family": "inet6", "local": "2001:db8::1", "prefixlen": 64,
             "temporary": True, "tentative": True, "deprecated": True},
            {"family": "inet6", "local": "2001:db8::2", "prefixlen": 64},
            {"family": "inet6", "local": "2001:db8::3", "prefixlen": 64,
             "deprecated": False},
        ]}])
        self.assertEqual(snap.state, "Collected")
        self.assertEqual(snap.records[0]["flags"], "temporary, deprecated, tentative")
        self.assertEqual(snap.records[1]["flags"], "Not reported")
        self.assertEqual(snap.records[2]["flags"], "None enabled among reported flags")
        self.assertTrue(snap.records[0]["_raw"]["temporary"])

    def test_array_and_boolean_flag_reporting_do_not_duplicate(self):
        snap = self.one_query("addresses", [{"ifname": "eth0", "addr_info": [
            {"family": "inet6", "local": "2001:db8::1", "prefixlen": 64,
             "flags": ["temporary"], "temporary": True, "nodad": True},
        ]}])
        self.assertEqual(snap.state, "Collected")
        self.assertEqual(snap.records[0]["flags"], "temporary, nodad")

    def test_bad_boolean_or_unknown_bits_type_is_partial(self):
        snap = self.one_query("addresses", [{"ifname": "eth0", "addr_info": [
            {"family": "inet6", "local": "2001:db8::1", "prefixlen": 64, "tentative": "true"},
            {"family": "inet6", "local": "2001:db8::2", "prefixlen": 64, "ifa_flags": 123},
            {"family": "inet6", "local": "2001:db8::3", "prefixlen": 64, "ifa_flags": "20"},
        ]}])
        self.assertEqual(snap.state, "Partial")
        self.assertEqual(len(snap.records), 1)
        self.assertIn("ifa_flags", snap.records[0]["_raw"])
        self.assertEqual(len(snap.errors), 2)

    def test_missing_prefix_is_not_a_complete_address(self):
        snap = self.one_query("addresses", [{"ifname": "eth0", "addr_info": [
            {"family": "inet", "local": "192.0.2.1"},
            {"family": "inet", "local": "192.0.2.2", "prefixlen": 24},
        ]}])
        self.assertEqual(snap.state, "Partial")
        self.assertEqual([r["address"] for r in snap.records], ["192.0.2.2"])

    def test_explicit_default_route_kept_and_missing_destinations_rejected(self):
        invalid = [
            {"dev": "eth0"}, {"gateway": "192.0.2.1"},
            {"via": {"family": "inet6", "addr": "2001:db8::1"}},
            {"nexthops": [{"gateway": "192.0.2.1", "weight": 1}]},
            {"nhid": 10}, {"type": "blackhole", "table": "123"},
            {"table": "main"}, {"protocol": "static"},
        ]
        snap = self.one_query("routes", invalid + [
            {"dst": "default", "dev": "eth0"},
            {"dst": "default", "type": "blackhole", "table": 42},
            {"dst": "192.0.2.0/24", "dev": "eth0"},
        ])
        self.assertEqual(snap.state, "Partial")
        self.assertEqual([r["destination"] for r in snap.records],
                         ["default", "default", "192.0.2.0/24"])
        self.assertEqual(len(snap.errors), len(invalid))

    def test_strict_integer_helper_rejects_fractional_or_boolean(self):
        for bad in (3.9, 3.0, True, False, "3.5", "3.0", "3tail", " 3", [], {}, None):
            with self.subTest(bad=bad):
                self.assertIsNone(module._int(bad, None))
        for value, expected in ((3, 3), ("3", 3), ("-2", -2), ("+4", 4), ("0", 0)):
            with self.subTest(value=value):
                self.assertEqual(module._int(value, None), expected)

    def test_fractional_indices_prefix_lengths_and_metrics_are_partial(self):
        cases = [
            ("interfaces", [{"ifname": "eth0", "ifindex": 2.9}]),
            ("interfaces", [{"ifname": "eth0", "mtu": 1500.5}]),
            ("addresses", [{"ifname": "eth0", "addr_info": [
                {"family": "inet", "local": "192.0.2.1", "prefixlen": 24.8}]}]),
            ("routes", [{"dst": "default", "metric": 7.7}]),
            ("rules", [{"priority": 100.2, "table": "main"}]),
            ("topology", [{"ifname": "eth0", "link_index": 2.2}]),
        ]
        for view, payload in cases:
            with self.subTest(view=view, payload=payload):
                snap = self.one_query(view, payload)
                self.assertEqual(snap.state, "Partial")
                self.assertEqual(snap.records, [])
                self.assertTrue(snap.errors)

    def test_preserves_valid_records_for_every_family_of_view(self):
        examples = {
            "interfaces": [{"ifname": "ok0", "ifindex": 3}, {"ifindex": 4}],
            "addresses": [{"ifname": "ok0", "addr_info": [
                {"family": "inet", "local": "192.0.2.1", "prefixlen": 24},
                {"family": "inet", "address": "192.0.2.2", "prefixlen": 24}]}],
            "routes": [{"dst": "default"}, {"dev": "eth0"}],
            "rules": [{"priority": 100, "table": "main"}, {"priority": 12}],
            "neighbours": [{"dst": "192.0.2.1", "dev": "eth0"}, {"dst": "bad", "dev": "eth0"}],
            "topology": [{"ifname": "ok0", "ifindex": 3}, {"ifindex": 4}],
        }
        for view, payload in examples.items():
            with self.subTest(view=view):
                snap = self.one_query(view, payload)
                self.assertEqual(snap.state, "Partial")
                self.assertEqual(len(snap.records), 1)
                self.assertEqual(len(snap.errors), 1)


if __name__ == "__main__":
    unittest.main()

class DisplayedFieldTypes006(unittest.TestCase):
    """Wrong JSON types must never become plausible facts in visible columns."""

    def test_malformed_link_types_are_partial_with_good_siblings(self):
        invalid = [
            {"ifname": "bad1", "operstate": False},
            {"ifname": "bad2", "master": {"bad": "object"}},
            {"ifname": "bad3", "linkinfo": "oops"},
            {"ifname": "bad4", "linkinfo": {"info_kind": ["veth"]}},
            {"ifname": "bad5", "link_type": {"ether": True}},
            {"ifname": "bad6", "link": ["parent"]},
        ]
        snap = SourceSemantics006.one_query("interfaces", invalid + [
            {"ifname": "eth0", "ifindex": 2, "flags": ["UP"], "operstate": "UP"}])
        self.assertEqual(snap.state, "Partial")
        self.assertEqual([r["interface"] for r in snap.records], ["eth0"])
        self.assertEqual(len(snap.errors), len(invalid))

    def test_topology_never_stringifies_malformed_master_parent_data(self):
        invalid = [
            {"ifname": "bad1", "master": True},
            {"ifname": "bad2", "link": {"parent": "eth0"}},
            {"ifname": "bad3", "linkinfo": {"info_kind": "vlan", "info_data": [4]}},
            {"ifname": "bad4", "ifindex": 4.2},
            {"ifname": "bad5", "linkinfo": {"info_kind": "vlan", "info_data": {"id": [10]}}},
        ]
        snap = SourceSemantics006.one_query("topology", invalid + [
            {"ifname": "vlan10", "ifindex": 12, "link": "eth0",
             "linkinfo": {"info_kind": "vlan", "info_data": {"id": 10}}},
        ])
        self.assertEqual(snap.state, "Partial")
        self.assertEqual(len(snap.records), 1)
        self.assertEqual(snap.records[0]["kind"], "vlan")
        self.assertEqual(len(snap.errors), len(invalid))

    def test_route_and_rules_reject_invalid_tables_and_actions(self):
        routes = SourceSemantics006.one_query("routes", [
            {"dst": "default", "table": 1.5},
            {"dst": "default", "table": {"label": "main"}},
            {"dst": "default", "type": []},
            {"dst": "default", "protocol": False},
            {"dst": "default", "table": "main", "type": "unicast"},
        ])
        self.assertEqual(routes.state, "Partial")
        self.assertEqual(len(routes.records), 1)
        self.assertEqual(len(routes.errors), 4)
        rules = SourceSemantics006.one_query("rules", [
            {"priority": 5, "table": False},
            {"priority": 6, "table": 1.5},
            {"priority": 7, "action": ""},
            {"priority": 8, "table": "main"},
        ])
        self.assertEqual(rules.state, "Partial")
        self.assertEqual(len(rules.records), 1)
        self.assertEqual(len(rules.errors), 3)

    def test_address_lifetimes_and_scope_use_reported_types(self):
        snap = SourceSemantics006.one_query("addresses", [{"ifname": "eth0", "addr_info": [
            {"family": "inet", "local": "192.0.2.1", "prefixlen": 24,
             "valid_life_time": 2.5},
            {"family": "inet", "local": "192.0.2.2", "prefixlen": 24,
             "scope": {}},
            {"family": "inet", "local": "192.0.2.3", "prefixlen": 24,
             "scope": "global", "valid_life_time": 4294967295},
        ]}])
        self.assertEqual(snap.state, "Partial")
        self.assertEqual([r["address"] for r in snap.records], ["192.0.2.3"])

    def test_neighbour_proxy_flag_type_validation(self):
        snap = SourceSemantics006.one_query("neighbours", [
            {"dst": "192.0.2.1", "dev": "eth0", "proxy": "true"},
            {"dst": "192.0.2.2", "dev": "eth0", "proxy": True},
        ])
        self.assertEqual(snap.state, "Partial")
        self.assertEqual([r["address"] for r in snap.records], ["192.0.2.2"])
