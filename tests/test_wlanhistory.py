"""WLAN history comes from events that name the WLAN, never from where a client is now."""
import json
import unittest
from contextlib import asynccontextmanager

from mcp import types

from coldaisle_connect import wlanhistory
from coldaisle_connect.config import Config
from coldaisle_connect.gateway import Gateway


def event(key, at, wlan, client="aa:aa:aa:00:00:01", **extra):
    parameters = {"CLIENT": {"id": client, "name": "phone"}, "DEVICE": {"name": "ap-1"}, "RADIO_BAND": {"name": "na"},
                  **{k: ({"id": v, "name": str(v)}) for k, v in extra.items()}}
    if wlan:
        parameters["WLAN"] = {"id": f"id-{wlan}", "name": wlan}
    return {"key": key, "timestamp": at, "parameters": parameters}


EVENTS = [event("CLIENT_CONNECTED_WIRELESS_2", 1000, "guest"),
          event("CLIENT_DISCONNECTED_WIRELESS_2", 2000, "guest", DURATION=60, DATA_UP=0, DATA_DOWN=500),
          event("CLIENT_CONNECTED_WIRELESS_2", 3000, "home"),
          event("CLIENT_DISCONNECTED_WIRELESS_2", 4000, "guest", "aa:aa:aa:00:00:02"),
          event("CLIENT_CONNECTED_WIRELESS_2", 5000, None)]


class HistoryTests(unittest.TestCase):
    def test_sessions_stay_with_the_wlan_they_happened_on(self):
        found = wlanhistory.history(EVENTS, "guest")
        self.assertEqual(found["clients_total"], 2)
        self.assertEqual(found["ended_sessions_total"], 2)
        first = next(c for c in found["clients"] if c["mac"].endswith("01"))
        self.assertEqual((first["duration_seconds"], first["bytes_up"], first["bytes_down"]), (60, 0, 500))
        self.assertEqual(found["events_without_a_wlan"], 1)

    def test_absent_values_are_unknown_not_zero(self):
        gone = next(c for c in wlanhistory.history(EVENTS, "id-guest")["clients"] if c["mac"].endswith("02"))
        self.assertEqual(gone["bytes_down"], "unknown")

    def test_pages_say_where_to_continue(self):
        page = wlanhistory.history(EVENTS, "guest", limit=1)
        self.assertEqual((len(page["ended_sessions"]), page["next_offset"]), (1, 1))
        self.assertIsNone(wlanhistory.history(EVENTS, "guest", offset=1, limit=1)["next_offset"])


class Controller:
    def __init__(self, replies):
        self.replies = replies

    async def list_tools(self, cursor=None):
        return types.ListToolsResult(tools=[types.Tool(name=n, description="d", inputSchema={"type": "object",
            "properties": {k: {} for k in ("hours", "limit", "device_type", "include_details", "summary")}},
            annotations=types.ToolAnnotations(readOnlyHint=True)) for n in self.replies])

    async def call_tool(self, name, args):
        return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(self.replies[name]))])


def replies(entries, wlan, more=False):
    return {"list_events": {"events": entries, "window_fully_read": not more, "more_available": more},
            "list_wlans": {"wlans": [{"_id": f"id-{wlan}", "name": wlan, "enabled": True}]},
            "list_devices": {"devices": [{"name": "ap-1", "vap_table": [
                {"essid": wlan, "wlanconf_id": f"id-{wlan}", "radio": "na", "num_sta": 0, "tx_bytes": 9, "rx_bytes": 0, "up": True}]}]}}


class ToolTests(unittest.IsolatedAsyncioTestCase):
    async def ask(self, sites, **args):
        @asynccontextmanager
        async def connector(backend, *_):
            yield Controller(sites[backend.namespace])

        gateway = Gateway(Config.model_validate({
            "auth": {"issuer": "https://identity.example.invalid", "jwks_url": "https://identity.example.invalid/keys",
                     "audience": "a", "resource_url": "https://mcp.example.invalid/mcp", "subjects": ["operator"]},
            "ledger_path": ":memory:",
            "backends": [{"namespace": space, "url": f"http://127.0.0.1:{9000 + i}/mcp",
                          "tools": {n: {"risk": "read", "description": "d"} for n in found}}
                         for i, (space, found) in enumerate(sites.items())]}), connector)
        self.addAsyncCleanup(gateway.shutdown)
        return await gateway.call("connect__wlan_history", args, ["connect.read"], "operator")

    async def test_counters_may_come_from_another_provider_of_the_same_controller(self):
        logs = replies(EVENTS, "guest")
        radios = {"list_devices": logs.pop("list_devices")}
        logs["list_devices"] = {"devices": [{"name": "ap-1"}]}
        answer = await self.ask({"a_key": logs, "b_local": radios}, wlan="guest")
        self.assertEqual(answer["sources"][0]["live_access_points"][0]["tx_bytes"], 9)

    async def test_a_log_larger_than_the_tool_output_limit_is_still_read(self):
        padded = [{**e, "message": "x" * 100_000} for e in EVENTS]
        answer = await self.ask({"one": replies(padded, "guest")}, wlan="guest")
        self.assertEqual(answer["sources"][0]["clients_total"], 2)

    async def test_the_same_name_at_two_sites_is_not_merged(self):
        answer = await self.ask({"one": replies(EVENTS, "guest"), "two": replies(EVENTS[:2], "guest", more=True),
                                 "three": replies([], "other")}, wlan="guest")
        self.assertEqual([s["source"] for s in answer["sources"]], ["one", "two"])
        self.assertEqual([s["clients_total"] for s in answer["sources"]], [2, 1])
        self.assertEqual([s["window_complete"] for s in answer["sources"]], [True, False])
        self.assertEqual(answer["not_found_in"], ["three"])
        live = answer["sources"][0]["live_access_points"][0]
        self.assertEqual((live["associated_now"], live["satisfaction"], live["tx_bytes"]), (0, "unknown", 9))


if __name__ == "__main__":
    unittest.main()
