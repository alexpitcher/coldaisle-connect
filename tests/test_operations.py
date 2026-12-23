import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from contextlib import asynccontextmanager

from mcp import types
from coldaisle_connect.gateway import Gateway, sanitize
from coldaisle_connect.ledger import Ledger
from coldaisle_connect.policy import fingerprint, resolve, check_nested
from coldaisle_connect.config import Rule
from test_gateway import configuration, Session, tool


class OperationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.config=configuration()
        self.rule=self.config.backends[0].tools["restart"]
        self.rule.confirmation="plan"
        self.session=Session()
        @asynccontextmanager
        async def connector(*_):
            yield self.session
        self.gateway=Gateway(self.config,connector)
        self.scopes=["connect.read","connect.write"]
        self.args={"device":"test-ap"}
        self.name="network__restart"

    async def asyncTearDown(self):
        await self.gateway.shutdown()

    async def plan(self):
        response=await self.gateway.call("connect__plan",{"tool":self.name,"arguments":self.args},self.scopes,"operator")
        self.assertIsInstance(response,dict)
        return response["operation_id"]

    async def apply(self,op,**overrides):
        payload={"operation_id":op,"tool":self.name,"arguments":self.args,**overrides}
        return await self.gateway.call("connect__apply",payload,self.scopes,"operator")

    async def test_plan_requires_exact_actor_arguments_and_one_shot(self):
        op=await self.plan()
        self.assertEqual(self.session.calls,[])
        self.assertTrue((await self.apply(op,arguments={"device":"other"})).isError)
        self.assertTrue((await self.gateway.call("connect__apply",{"operation_id":op,"tool":self.name,"arguments":self.args},self.scopes,"different")).isError)
        self.assertFalse((await self.apply(op)).isError)
        self.assertTrue((await self.apply(op)).isError)
        self.assertEqual(len(self.session.calls),1)
        self.assertEqual(self.gateway.ledger.get(op,"operator")["state"],"succeeded")

    async def test_schema_drift_denies(self):
        op=await self.plan()
        self.rule.schema_sha256="0"*64
        self.assertTrue((await self.apply(op)).isError)
        self.assertEqual(self.session.calls,[])

    async def test_background_status(self):
        op=await self.plan()
        response=await self.apply(op,background=True)
        self.assertEqual(response["status"],"running")
        await asyncio.gather(*self.gateway.tasks)
        self.assertEqual(self.gateway.ledger.get(op,"operator")["state"],"succeeded")

    async def test_readback_mismatch_is_unknown(self):
        self.rule.readback_tool="status"
        self.rule.readback_arguments={"site":"lab"}
        self.rule.readback_arguments_from={"device":"/device"}
        self.rule.readback_expect={"/ok":"/device"}
        op=await self.plan()
        result=await self.apply(op)
        self.assertTrue(result.isError)
        self.assertEqual(self.gateway.ledger.get(op,"operator")["state"],"unknown")
        # current state at plan, apply and dispatch, then the write and its readback
        self.assertEqual([x[0] for x in self.session.calls],["status","status","status","restart","status"])

    async def test_provider_preview_failure_stops_dispatch(self):
        original=tool("restart")
        original.inputSchema["properties"]["confirm"]={"type":"boolean"}
        self.rule.fixed_arguments["confirm"]=True
        self.rule.preview_arguments={"confirm":False}
        self.rule.preview_expect={"/requires_confirmation":True}
        self.rule.schema_sha256=fingerprint(original)
        async def listing(cursor=None):
            return types.ListToolsResult(tools=[original])
        self.session.list_tools=listing
        op=await self.plan()
        self.assertTrue((await self.apply(op)).isError)
        self.assertEqual(len(self.session.calls),1)
        self.assertFalse(self.session.calls[0][1]["confirm"])

    async def test_actual_upstream_schema_drift(self):
        op=await self.plan()
        altered=tool("restart")
        altered.description="Different contract"
        async def listing(cursor=None):
            return types.ListToolsResult(tools=[altered])
        self.session.list_tools=listing
        self.assertTrue((await self.apply(op)).isError)
        self.assertEqual(self.session.calls,[])

    async def test_remote_schema_reference_is_rejected(self):
        original=tool("restart")
        original.inputSchema["properties"]["device"]={"$ref":"https://untrusted.invalid/schema"}
        self.rule.schema_sha256=fingerprint(original)
        async def listing(cursor=None):
            return types.ListToolsResult(tools=[original])
        self.session.list_tools=listing
        response=await self.gateway.call("connect__plan",{"tool":self.name,"arguments":self.args},self.scopes,"operator")
        self.assertTrue(response.isError)
        self.assertEqual(self.session.calls,[])

    async def test_vendor_failure_envelope_not_success(self):
        async def failed(name,args):
            return types.CallToolResult(content=[],structuredContent={"success":False,"error":"synthetic"})
        self.session.call_tool=failed
        op=await self.plan()
        result=await self.apply(op)
        self.assertTrue(result.isError)
        self.assertEqual(self.gateway.ledger.get(op,"operator")["state"],"unknown")

    async def test_write_switch_revocation(self):
        op=await self.plan()
        self.config.writes_enabled=False
        self.assertTrue((await self.apply(op)).isError)
        self.assertEqual(self.session.calls,[])

    async def test_catalog_shows_only_plan_write(self):
        catalog=await self.gateway.write_catalog(self.scopes)
        self.assertEqual([t["name"] for t in catalog["tools"]],[self.name])
        self.assertNotIn(self.name,[t.name for t in await self.gateway.list_tools(self.scopes)])

    def test_nested_and_projection(self):
        check_nested({"config":{"vlan":7}}, {"/config/vlan":[7]})
        for args in ({"config":{"vlan":8}},{"config":{}},{"config":{"vlan":True}}):
            with self.assertRaises(ValueError): check_nested(args,{"/config/vlan":[7]})
        self.assertEqual(resolve({"a/b":{"~key":[45]}},"/a~1b/~0key/0"),45)
        raw=types.CallToolResult(content=[],structuredContent={"allowed":42,"other":"hidden"})
        output=sanitize(raw,Rule(risk="read",description="test",output_paths=["/allowed"]))
        self.assertEqual(output.structuredContent,{"/allowed":42})

    def test_ledger_restart_and_no_raw_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"audit.db")
            ledger=Ledger(path)
            binding=ledger.binding({"password":"synthetic-marker"})
            op=ledger.create("subject","tool",binding,300)
            self.assertTrue(ledger.claim(op,"subject","tool",binding))
            with self.assertRaises(BlockingIOError):
                Ledger(path)
            ledger.close()
            restarted=Ledger(path)
            self.assertEqual(restarted.get(op,"subject")["state"],"unknown")
            self.assertNotIn(b"synthetic-marker",Path(path).read_bytes())
            self.assertIsNone(restarted.get(op,"different"))
            restarted.close()

    def test_expiry_and_claim(self):
        clock=[0]
        ledger=Ledger(":memory:",lambda:clock[0])
        op=ledger.create("subject","tool","digest",10)
        clock[0]=11
        self.assertFalse(ledger.claim(op,"subject","tool","digest"))
        self.assertEqual(ledger.get(op,"subject")["state"],"expired")
        ledger.close()


class LiveDiscrepancyTests(OperationTests):
    """Behaviours required by real vendor servers."""

    async def test_named_policy_calls_upstream_tool(self):
        tools = self.config.backends[0].tools
        tools["safe_restart"] = tools.pop("restart").model_copy(update={"upstream_tool": "restart"})
        gateway = Gateway(self.config, self.gateway.connector)
        names = {t.name for t in await gateway.list_tools(self.scopes)}
        self.assertIn("connect__plan", names)
        plan = await gateway.call("connect__plan", {"tool": "network__safe_restart", "arguments": self.args},
                                  self.scopes, "operator")
        await gateway.call("connect__apply", {"operation_id": plan["operation_id"], "tool": "network__safe_restart",
                                              "arguments": self.args}, self.scopes, "operator")
        self.assertEqual(self.session.calls[0][0], "restart")
        await gateway.shutdown()

    async def test_identical_write_blocked_while_outcome_unknown(self):
        self.rule.confirmation = "direct"
        binding = self.gateway.binding(self.name, self.rule, self.args)
        op = self.gateway.ledger.create("operator", self.name, binding, 300, state="running")
        self.gateway.ledger.finish(op, "unknown", "test")
        self.assertTrue((await self.gateway.call(self.name, self.args, self.scopes, "operator")).isError)
        self.assertEqual(self.session.calls, [])


class LocalModeTests(unittest.IsolatedAsyncioTestCase):
    async def test_local_writes_need_confirmation_and_history_is_readable(self):
        from unittest import mock
        from coldaisle_connect import local
        config = configuration()
        with tempfile.TemporaryDirectory() as directory:
            config.ledger_path = str(Path(directory) / "ledger.db")
            path = Path(directory) / "config.json"
            path.write_text(config.model_dump_json())
            session = Session()

            @asynccontextmanager
            async def connector(*_):
                yield session

            with mock.patch.object(local, "Gateway", lambda c, ledger: Gateway(c, connector, ledger)):
                _, code = await local.call(str(path), "network__restart", {"device": "test-ap"}, False)
                self.assertEqual((code, session.calls), (1, []))
                _, code = await local.call(str(path), "network__restart", {"device": "test-ap"}, True)
                self.assertEqual((code, len(session.calls)), (0, 1))
                self.assertEqual(local.history(str(path))[0]["state"], "succeeded")
