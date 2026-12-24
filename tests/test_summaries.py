"""Effective schemas, and the client facts a short summary omits."""
import unittest

from mcp import types

from coldaisle_connect.config import Rule
from coldaisle_connect.gateway import Gateway
from coldaisle_connect.summaries import attachment

from test_change_safety import SCOPES, Base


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


class AgreementTests(Base):
    async def test_discovery_and_invocation_agree_under_different_grants(self):
        self.build(grants={"viewer": ["lab__show"]})
        for subject in ("operator", "viewer"):
            tools = {t.name: t for t in await self.gateway.list_tools(SCOPES, subject)}
            self.assertEqual("lab__rename" in tools, subject == "operator")
            if subject == "operator":
                advertised = tools["lab__rename"].inputSchema["properties"]["device"]
                self.assertIn({"enum": ["ap"]}, advertised.get("allOf", [advertised]))
                self.assertTrue((await self.call("lab__rename", {"device": "other", "label": "x"}, subject)).isError)
            result = await self.call("lab__rename", {"device": "ap", "label": "x"}, subject)
            self.assertEqual(result.isError, subject == "viewer")
        self.assertEqual(len(self.device.writes), 1)

    async def test_descriptions_name_tools_that_exist_including_plan_only_ones(self):
        self.build(confirmation="plan")
        rules = self.gateway.config.backends[0].tools
        rules["show"].upstream_tool = "mist_show"
        rules["rename"].description = "Call mist_show first"
        catalog = await self.gateway.write_catalog(SCOPES, "operator")
        self.assertEqual(catalog["tools"][0]["description"], "Call lab__show first")
