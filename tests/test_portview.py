"""The wired port view states what each source showed, and what none can show."""
import json
import unittest
from contextlib import asynccontextmanager

from mcp import types

from coldaisle_connect.config import Config
from coldaisle_connect import portview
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


class PortFactTests(unittest.TestCase):
    def test_a_one_way_link_shows_zero_received_and_resets_are_not_deltas(self):
        first = {"tx_bytes": 100, "rx_bytes": 0, "tx_packets": 5, "rx_packets": 0}
        out = portview.counters(first, {"tx_bytes": 900, "rx_bytes": 0, "tx_packets": 1, "rx_packets": 0})
        self.assertEqual(out["delta"], {"tx_bytes": 800, "rx_bytes": 0, "tx_packets": "counter_reset", "rx_packets": 0})
        self.assertEqual(portview.counters({"up": False})["state"], "unsupported")

    def test_vlans_are_named_and_a_default_port_is_not_guessed(self):
        networks = [{"_id": "a", "name": "Users", "vlan": 30}, {"_id": "b", "name": "Servers", "vlan": 20},
                    {"_id": "c", "name": "Guest", "vlan": 40}]
        out = portview.vlans({"native_networkconf_id": "a", "excluded_networkconf_ids": ["c"]}, networks)
        self.assertEqual((out["native"]["vlan"], [v["name"] for v in out["tagged"]]), (30, ["Servers"]))
        self.assertEqual(portview.vlans({"native_networkconf_id": "a", "tagged_vlan_mgmt": "block_all"}, networks)["tagged"], [])
        self.assertEqual(portview.vlans(None, networks)["state"], "empty")

    def test_a_disagreeing_uplink_speed_is_flagged(self):
        self.assertTrue(portview.uplink_conflict({"speed": 100}, 1000)["conflict"])
        self.assertFalse(portview.uplink_conflict({"speed": 1000}, 1000)["conflict"])
        self.assertEqual(portview.uplink_conflict({}, 1000), {"device_speed": "unknown"})

    def test_a_down_link_reports_down_without_inventing_a_neighbour(self):
        self.assertEqual(portview.find_port({"details": {"port_table": [{"port_idx": 3, "up": False}]}}, 3)["up"], False)
        self.assertEqual(portview.neighbours({"details": {"lldp_table": []}}, 3), [])


class ReservationTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_fixed_addresses_of_clients_on_the_port_are_reported(self):
        gateway = Gateway.__new__(Gateway)
        gateway.routes = {"site__list_dhcp_leases": None}

        async def read(name, args):
            return "ok", {"result": [
                {"mac": "AA:BB:CC:00:00:01", "use_fixedip": True, "fixed_ip": "192.0.2.5"},
                {"mac": "aa:bb:cc:00:00:02", "use_fixedip": True, "fixed_ip": "192.0.2.6"},
                {"mac": "aa:bb:cc:00:00:03", "use_fixedip": False, "fixed_ip": "192.0.2.7"}]}

        out = await gateway.reservations(["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:03"], read)
        self.assertEqual([r["address"] for r in out["entries"]], ["192.0.2.5"])


class MonitoredPortTests(unittest.IsolatedAsyncioTestCase):
    async def test_forwarding_and_arp_are_joined_for_the_matching_port_only(self):
        gateway = Gateway.__new__(Gateway)
        gateway.routes = {"mon__device_ports": None}

        async def read(name, args):
            if name.endswith("device_ports"):
                return "ok", {"ports": [{"port_id": 7, "ifName": "1/1/2", "ifIndex": 2}, {"port_id": 8, "ifName": "1/1/12", "ifIndex": 12}]}
            if name.endswith("port_fdb"):
                self.assertEqual(args["port_id"], 7)
                return "ok", {"macs": [{"mac_address": "aabbcc000001", "updated_at": "2026-01-01"}]}
            if name.endswith("arp_search"):
                return "ok", {"arp": [{"ipv4_address": "192.0.2.4"}]}
            return "ok", {"links": [{"local_port_id": 7, "remote_hostname": "ap", "protocol": "lldp"}, {"local_port_id": 8}]}

        out = await gateway.monitored("192.0.2.1", 2, read)
        self.assertEqual(out["arp_table"]["entries"], [{"mac": "aa:bb:cc:00:00:01", "address": "192.0.2.4"}])
        self.assertEqual([n["remote_hostname"] for n in out["monitored_neighbours"]["entries"]], ["ap"])
        missing = await gateway.monitored("192.0.2.1", 5, read)
        self.assertEqual(missing["forwarding_table"]["state"], "unsupported")
