"""The wired port view states what each source showed, and what none can show."""
import json
import unittest
from contextlib import asynccontextmanager

from mcp import types

from coldaisle_connect.config import Config
from coldaisle_connect.gateway import Gateway

SWITCH = "aa:bb:cc:dd:ee:01"
REPLIES = {
    "get_port_stats": {"details": {"port_table": [{"port_idx": 2, "up": True, "speed": 1000, "tx_bytes-r": 40, "rx_bytes-r": 0,
                                                   "last_connection": {"mac": "m1", "connected": False, "last_seen": 1}}]}},
    "get_lldp_neighbors": {"details": {"lldp_table": []}},
    "get_switch_ports": {"details": {"port_overrides": []}},
    "list_devices": {"devices": []},
    "list_clients": {"result": [{"mac": "m2", "sw_mac": SWITCH, "sw_port": 2, "last_seen": 1},
                                {"mac": "m3", "sw_mac": SWITCH, "sw_port": 9}]},
}


class Controller:
    async def list_tools(self, cursor=None):
        return types.ListToolsResult(tools=[types.Tool(name=n, description="d", inputSchema={"type": "object",
            "properties": {"mac_address": {"type": "string"}, "status": {"type": "string"}}},
            annotations=types.ToolAnnotations(readOnlyHint=True)) for n in REPLIES])

    async def call_tool(self, name, args):
        return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(REPLIES[name]))])


@asynccontextmanager
async def connector(*args):
    yield Controller()


def gateway(grants=None):
    return Gateway(Config.model_validate({
        "auth": {"issuer": "https://identity.example.invalid", "jwks_url": "https://identity.example.invalid/keys",
                 "audience": "a", "resource_url": "https://mcp.example.invalid/mcp", "subjects": ["operator"],
                 **({"grants": grants} if grants else {})},
        "ledger_path": ":memory:",
        "backends": [{"namespace": "site", "url": "http://127.0.0.1:9000/mcp",
                      "tools": {n: {"risk": "read", "description": "d"} for n in REPLIES}}]}), connector)


class PortViewTests(unittest.IsolatedAsyncioTestCase):
    async def view(self, port=2, grants=None):
        built = gateway(grants)
        self.addAsyncCleanup(built.shutdown)
        return await built.call("connect__wired_port", {"switch_mac": SWITCH.upper(), "port": port}, ["connect.read"], "operator")

    async def test_evidence_is_scoped_to_the_port_and_marked(self):
        view = await self.view()
        self.assertEqual(view["rates"]["samples"][0]["rx_bytes_per_second"], 0)
        self.assertEqual(view["lldp"]["state"], "empty")
        self.assertEqual([c["mac"] for c in view["learned_clients"]["entries"]], ["m2"])
        self.assertEqual(view["learned_clients"]["entries"][0]["observed"], "historical")
        self.assertFalse(view["last_connection"]["connected"])
        for absent in ("forwarding_table", "spanning_tree", "cumulative_counters"):
            self.assertEqual(view[absent]["state"], "unsupported")

    async def test_a_source_the_caller_may_not_read_says_denied(self):
        view = await self.view(grants={"operator": ["site__get_port_stats"]})
        self.assertEqual(view["lldp"]["state"], "denied")
        self.assertEqual(view["learned_clients"]["state"], "denied")

    async def test_a_client_list_without_ports_is_unsupported_not_empty(self):
        kept = REPLIES["list_clients"]
        self.addCleanup(REPLIES.__setitem__, "list_clients", kept)
        REPLIES["list_clients"] = {"result": [{"mac": "m4"}]}
        self.assertEqual((await self.view())["learned_clients"]["state"], "unsupported")

    async def test_an_unknown_port_is_not_invented(self):
        self.assertFalse((await self.view(port=7))["found"])
