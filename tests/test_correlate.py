"""Conflicting topology, duplicate and stale observations, and nothing invented."""
import unittest

from coldaisle_connect import correlate
from coldaisle_connect.profiles import propose

A, B, C = "020000000001", "020000000002", "020000000003"


class CorrelateTests(unittest.TestCase):
    def test_links_carry_their_evidence_and_conflicting_parents_are_reported(self):
        one = [{**link, "source": "one"} for link in correlate.links({"clients": [{"mac": A, "sw_mac": B, "sw_port": 4}]})]
        two = [{**link, "source": "two"} for link in correlate.links([{"mac": A, "uplink": {"uplink_mac": C}}])]
        self.assertEqual(one, [{"mac": A, "parent": B, "evidence": "sw_mac", "parent_port": 4, "source": "one"}])
        conflict = correlate.link_conflicts(one + two)[0]
        self.assertEqual(conflict["values"], {B: ["one"], C: ["two"]})

    def test_no_link_is_invented(self):
        self.assertEqual(list(correlate.links([{"mac": A, "ip": "192.0.2.1"}, {"mac": B, "ip": "192.0.2.1"}])), [])

    def test_duplicate_macs_within_one_source(self):
        found = [{"source": "one", "mac": A, "name": "x"}, {"source": "one", "mac": A, "name": "y"},
                 {"source": "two", "mac": A, "name": "x"}]
        self.assertEqual(correlate.duplicates(found), [{"source": "one", "mac": A, "records": 2}])

    def test_stale_and_unknown_are_not_offline(self):
        self.assertEqual(correlate.freshness({"last_seen": 1000}, 10**6), "stale")
        self.assertEqual(correlate.freshness({"last_seen": 999_000}, 10**6), "current")
        self.assertEqual(correlate.freshness({}, 10**6), "unknown")

    def test_a_client_rename_is_read_back_and_limited_to_approved_clients(self):
        def entry(name, read):
            return {"name": name, "description": name, "schema_sha256": "0" * 64, "annotations": {"readOnlyHint": read},
                    "inputSchema": {"type": "object", "properties": {"mac_address": {"type": "string"}, "name": {"type": "string"},
                                                                  "confirm": {"type": "boolean"}}}}

        catalog = [entry("unifi_get_client_details", True), entry("unifi_rename_client", False)]
        rule = propose("unifi", catalog, clients=["02:00:00:00:00:01"])["tools"]["rename_client"]
        self.assertEqual(rule["readback_expect"], {"/client/name": "/name"})
        self.assertEqual(rule["allowed_arguments"], {"mac_address": ["02:00:00:00:00:01"]})
        self.assertEqual(propose("unifi", catalog, everything=True)["tools"]["rename_client"]["readback_tool"],
                         "get_client_details")
