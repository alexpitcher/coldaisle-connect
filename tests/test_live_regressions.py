"""Regressions seen from a hosted client: exact port undo, honest refusals, uncertain writes, short results."""
import asyncio
import json
import unittest
from contextlib import asynccontextmanager
from copy import deepcopy

from mcp import types

from coldaisle_connect.config import Config
from coldaisle_connect.gateway import Gateway, brief, rename
from coldaisle_connect.policy import fingerprint
from coldaisle_connect.profiles import propose

from test_change_safety import SCOPES, Base, config

MAC = "02:00:00:00:00:09"
AUTH = {"issuer": "https://identity.example.invalid", "jwks_url": "https://identity.example.invalid/keys",
        "audience": "a", "resource_url": "https://mcp.example.invalid/mcp", "subjects": ["operator"]}


def upstream_tool(name, read, **properties):
    return types.Tool(name=name, description=name, inputSchema={"type": "object", "properties": properties,
        "required": ["mac_address"]}, annotations=types.ToolAnnotations(readOnlyHint=read))


TOOLS = [
    upstream_tool("unifi_set_switch_port_profile", False, mac_address={"type": "string"}, port_overrides={"type": "array"},
                  remove_port_idxs={"type": "array"}, confirm={"type": "boolean"}),
    upstream_tool("unifi_get_switch_ports", True, mac_address={"type": "string"}),
    upstream_tool("unifi_get_port_stats", True, mac_address={"type": "string"}),
]


class Switch:
    def __init__(self, overrides):
        self.overrides = {o["port_idx"]: dict(o) for o in overrides}

    async def list_tools(self, cursor=None):
        return types.ListToolsResult(tools=TOOLS)

    def reply(self, data):
        return types.CallToolResult(content=[], structuredContent=data)

    async def call_tool(self, name, args):
        if name == "unifi_get_switch_ports":
            return self.reply({"success": True, "details": {"port_overrides": list(deepcopy(self.overrides).values())}})
        if name == "unifi_get_port_stats":
            row = {"port_idx": 5, "name": "Port 5", "poe_mode": "auto", **self.overrides.get(5, {})}
            return self.reply({"success": True, "details": {"port_table": [row]}})
        if not args["confirm"]:
            return self.reply({"success": True, "requires_confirmation": True})
        for index in args.get("remove_port_idxs", []):
            self.overrides.pop(index, None)
        for change in args.get("port_overrides", []):
            self.overrides.setdefault(change["port_idx"], {}).update(change)
        return self.reply({"success": True})


class PortUndoTests(unittest.IsolatedAsyncioTestCase):
    def build(self, overrides):
        self.switch = Switch(overrides)
        catalog = [{"name": t.name, "description": t.description, "schema_sha256": fingerprint(t),
                    "inputSchema": t.inputSchema, "annotations": t.annotations.model_dump()} for t in TOOLS]
        tools = propose("unifi", catalog, target=MAC, ports=[5])["tools"]

        @asynccontextmanager
        async def connector(*args):
            yield self.switch

        gateway = Gateway(Config.model_validate({"auth": AUTH, "writes_enabled": True, "ledger_path": ":memory:",
            "backends": [{"namespace": "sw", "url": "http://127.0.0.1:9000/mcp", "tools": tools}]}), connector)
        self.addAsyncCleanup(gateway.shutdown)
        return gateway

    async def change(self, gateway, port=5):
        return await gateway.call("sw__set_spare_port", {"port_overrides": [{"port_idx": port, "name": "lab"}]},
                                  SCOPES, "operator")

    async def test_new_override_is_removed_by_the_undo_and_neighbours_survive(self):
        neighbour = {"port_idx": 6, "name": "keep"}
        gateway = self.build([neighbour])
        undo = (await self.change(gateway)).structuredContent["operation"]["undo"]
        self.assertEqual(undo["tool"], "sw__reset_spare_port")
        self.assertFalse((await gateway.call(undo["tool"], undo["arguments"], SCOPES, "operator")).isError)
        self.assertEqual(list(self.switch.overrides.values()), [neighbour])

    async def test_existing_value_is_restored_and_other_fields_kept(self):
        original = {"port_idx": 5, "name": "before", "poe_mode": "off"}
        gateway = self.build([original])
        undo = (await self.change(gateway)).structuredContent["operation"]["undo"]
        self.assertEqual(undo["tool"], "sw__set_spare_port")
        await gateway.call(undo["tool"], undo["arguments"], SCOPES, "operator")
        self.assertEqual(self.switch.overrides[5], original)

    async def test_no_undo_is_claimed_when_a_field_would_be_left_behind(self):
        gateway = self.build([{"port_idx": 5, "poe_mode": "off"}])
        operation = (await self.change(gateway)).structuredContent["operation"]
        self.assertNotIn("undo", operation)
        self.assertIn("name", operation["undo_note"])

    async def test_unapproved_port_is_denied_and_removal_is_not_advertised_there(self):
        gateway = self.build([])
        self.assertTrue((await self.change(gateway, port=6)).isError)
        self.assertEqual(self.switch.overrides, {})
        listed = {t.name: t for t in await gateway.list_tools(SCOPES, "operator")}
        self.assertNotIn("remove_port_idxs", listed["sw__set_spare_port"].inputSchema["properties"])


class RefusalTests(Base):
    async def test_a_stale_tool_name_is_explained_with_the_current_one(self):
        self.build()
        text = (await self.call("old__rename", {})).content[0].text
        self.assertIn("lab__rename", text)
        self.assertIn("Refresh", text)

    async def test_a_known_tool_says_which_permission_is_missing(self):
        self.build()
        result = await self.gateway.call("lab__rename", {"device": "ap", "label": "x"}, ["connect.read"], "operator")
        self.assertIn("missing_write_scope", result.content[0].text)


class UncertainWriteTests(Base):
    ARGS = {"device": "ap", "label": "new"}

    def slow(self, seconds=0.2):
        self.build()
        self.gateway.config.write_wait_seconds = 0.02
        original = self.device.call_tool

        async def delayed(name, args):
            if name == "rename":
                await asyncio.sleep(seconds)
            return await original(name, args)

        self.device.call_tool = delayed

    async def finished(self, operation):
        await asyncio.gather(*self.gateway.tasks)
        return await self.call("connect__operation_status", {"operation_id": operation})

    async def test_a_slow_write_answers_running_then_completes(self):
        self.slow()
        first = (await self.call("lab__rename", self.ARGS)).structuredContent["operation"]
        self.assertEqual(first["status"], "running")
        self.assertIn("running", (await self.call("lab__rename", self.ARGS)).content[0].text)
        self.assertEqual((await self.finished(first["operation_id"]))["state"], "succeeded")
        self.assertEqual(len(self.device.writes), 1)

    async def test_a_client_that_disconnects_does_not_stop_the_write(self):
        self.slow()
        self.gateway.config.write_wait_seconds = 30
        caller = asyncio.create_task(self.call("lab__rename", self.ARGS))
        await asyncio.sleep(0.05)
        caller.cancel()
        operation = (await self.call("connect__operations", {}))["operations"][0]["id"]
        self.assertEqual((await self.finished(operation))["state"], "succeeded")
        self.assertEqual(self.device.label, "new")

    async def test_reconcile_reads_without_writing_or_claiming_proof(self):
        self.build()
        original = self.device.call_tool

        async def lost_reply(name, args):
            result = await original(name, args)
            if name == "rename":
                raise TimeoutError
            return result

        self.device.call_tool = lost_reply
        done = await self.call("lab__rename", self.ARGS)
        operation = done.structuredContent["operation"]
        self.assertEqual(operation["status"], "unknown")
        answer = await self.call("connect__reconcile", {"operation_id": operation["operation_id"],
                                                        "tool": "lab__rename", "arguments": self.ARGS})
        self.assertTrue(answer["requested_state_observed"])
        self.assertIn("does not prove", answer["meaning"])
        self.assertEqual(len(self.device.writes), 1)

    async def test_an_unchanged_write_says_so(self):
        self.build()
        operation = (await self.call("lab__rename", {"device": "ap", "label": "old"})).structuredContent["operation"]
        self.assertIn("already present", operation["no_change"])


class ShortResultTests(Base):
    async def test_a_write_returns_only_the_fields_it_set(self):
        self.build()
        original = self.device.call_tool

        async def bulky(name, args):
            result = await original(name, args)
            result.structuredContent["device"]["radio_table"] = ["x" * 200] * 50
            return result

        self.device.call_tool = bulky
        result = await self.call("lab__rename", {"device": "ap", "label": "new"})
        self.assertEqual(result.structuredContent["result"]["verified"], {"/device/label": "new"})
        self.assertNotIn("radio_table", result.model_dump_json())
        metrics = await self.call("connect__metrics", {})
        self.assertEqual(metrics["samples"], 1)
        self.assertLessEqual({"connect", "discover", "dispatch", "readback"}, set(metrics["stages"]))


class UnverifiedReplyTests(unittest.TestCase):
    def test_bulk_is_named_not_repeated(self):
        raw = types.CallToolResult(content=[], structuredContent={"success": True,
            "device": {"led": "off", "radio_table": [{"x": "y" * 100}] * 30, "note": "z" * 2000}})
        short = brief(raw).structuredContent
        self.assertEqual(short["device"]["led"], "off")
        self.assertIn("30 items omitted", short["device"]["radio_table"])
        self.assertLess(len(json.dumps(short)), 400)


class DescriptionTests(unittest.TestCase):
    def test_references_to_provider_names_follow_the_exposed_names(self):
        self.assertEqual(rename("See mist_get_constants; mist_other stays", {"mist_get_constants": "mist__get_constants"}),
                         "See mist__get_constants; mist_other stays")
