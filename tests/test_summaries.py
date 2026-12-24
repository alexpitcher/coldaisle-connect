"""Effective schemas, and the client facts a short summary omits."""
import unittest

from mcp import types

from coldaisle_connect.config import Rule
from coldaisle_connect.gateway import Gateway
from coldaisle_connect.summaries import attachment


class AttachmentTests(unittest.TestCase):
    def test_wired_attachment_keeps_zero_and_marks_absent(self):
        found = attachment({"is_wired": True, "status": "online", "sw_mac": "aa", "sw_port": 3,
                            "wired-rx_bytes": 0, "last_seen": 0})
        self.assertEqual(found["medium"], "wired")
        self.assertEqual(found["current"]["switch_port"], 3)
        self.assertEqual(found["current"]["rx_bytes"], 0)
        self.assertEqual(found["current"]["tx_bytes"], "unknown")

    def test_an_offline_client_is_historical(self):
        found = attachment({"is_wired": False, "status": "offline", "ap_mac": "bb", "last_uplink_name": "ap"})
        self.assertEqual(found["historical"]["ap_mac"], "bb")
        self.assertNotIn("current", found)
        self.assertEqual(found["last_uplink"], {"name": "ap"})


class SchemaTests(unittest.TestCase):
    def test_only_the_effective_choices_are_advertised(self):
        tool = types.Tool(name="t", inputSchema={"type": "object", "properties": {
            "kind": {"type": "string", "enum": ["a", "b", "c"], "description": "any"}}})
        rule = Rule(risk="read", description="d", allowed_arguments={"kind": ["b"]},
                    argument_descriptions={"kind": "only b"})
        self.assertEqual(Gateway.schema(tool, rule)["properties"]["kind"],
                         {"type": "string", "enum": ["b"], "description": "only b"})
