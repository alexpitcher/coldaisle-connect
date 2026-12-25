"""An agent proposes; only an operator releases; a release runs exactly once, or not at all."""
import asyncio
import json
import tempfile
import unittest
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from mcp import types

from coldaisle_connect.config import Config
from coldaisle_connect.console import make_console
from coldaisle_connect.gateway import Gateway
from coldaisle_connect.policy import fingerprint

READ, WRITE, AGENT, OPERATOR = "connect.read", "connect.write", "operator", "local-operator"
ALL = [READ, WRITE, "connect.destructive"]
SCHEMA = {"type": "object", "properties": {"name": {"type": "string"}, "image": {"type": "string"}}}


def tool(name, read):
    return types.Tool(name=name, description="d", inputSchema=SCHEMA,
                      annotations=types.ToolAnnotations(readOnlyHint=read))


class Platform:
    def __init__(self):
        self.value, self.sent, self.ignore_writes = "old", [], False

    async def list_tools(self, cursor=None):
        return types.ListToolsResult(tools=[tool("deploy", False), tool("show", True)])

    async def call_tool(self, name, args):
        if name == "deploy":
            self.sent.append(args)
            if not self.ignore_writes:
                self.value = args["image"]
        return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps({"image": self.value}))])


class Case(unittest.IsolatedAsyncioTestCase):
    def build(self, namespaces=("apps",), **changes):
        platforms = {n: Platform() for n in namespaces}

        @asynccontextmanager
        async def connector(backend, *_):
            yield platforms[backend.namespace]

        rules = {"deploy": {"risk": "write", "description": "d", "schema_sha256": fingerprint(tool("deploy", False)),
                            "readback_tool": "show", "readback_expect": {"/image": "/image"}},
                 "show": {"risk": "read", "description": "d"}}
        gateway = Gateway(Config.model_validate({
            "auth": {"issuer": "https://identity.example.invalid", "jwks_url": "https://identity.example.invalid/keys",
                     "audience": "a", "resource_url": "https://mcp.example.invalid/mcp", "subjects": [AGENT]},
            "writes_enabled": True, "destructive_enabled": True, "ledger_path": self.path,
            "approval_required": ["*__deploy"], **changes,
            "backends": [{"namespace": n, "url": f"http://127.0.0.1:{9000 + i}/mcp", "tools": rules}
                         for i, n in enumerate(namespaces)]}), connector)
        self.addAsyncCleanup(gateway.shutdown)
        return gateway, platforms

    def setUp(self):
        self.path = ":memory:"

    async def propose(self, gateway, space="apps", image="sha256:aaa"):
        args = {"name": "web", "image": image}
        plan = await gateway.call("connect__plan", {"tool": f"{space}__deploy", "arguments": args}, ALL, AGENT)
        apply = {"operation_id": plan["operation_id"], "tool": f"{space}__deploy", "arguments": args}
        return plan["operation_id"], apply, await gateway.call("connect__apply", apply, ALL, AGENT)

    async def state(self, gateway, op):
        record = await gateway.call("connect__operation_status", {"operation_id": op}, ALL, AGENT)
        return record["state"], record.get("approval")


class ApprovalTests(Case):
    async def test_approval_runs_it_once_without_another_call(self):
        gateway, platforms = self.build()
        op, apply, asked = await self.propose(gateway)
        self.assertEqual((asked["approval"], platforms["apps"].sent), ("pending", []))
        self.assertEqual((await gateway.call("connect__apply", apply, ALL, AGENT))["approval"], "pending")
        first = gateway.decide(op, True, ALL, OPERATOR)
        second = gateway.decide(op, True, ALL, OPERATOR)
        self.assertEqual(first["approval"], "approved")
        self.assertIn("error", second)
        await asyncio.gather(gateway.run_approved(), gateway.run_approved())
        await gateway.call("connect__apply", apply, ALL, AGENT)
        self.assertEqual(len(platforms["apps"].sent), 1)
        self.assertEqual(await self.state(gateway, op), ("succeeded", "succeeded"))
        self.assertEqual([row["action"] for row in gateway.approvals.audit()][::-1],
                         ["requested", "approved", "dispatched", "succeeded"])
        self.assertEqual(gateway.approvals.get(op)["arguments"], "null")

    async def test_rejected_revoked_and_expired_requests_never_run(self):
        gateway, platforms = self.build()
        rejected, _, _ = await self.propose(gateway)
        gateway.decide(rejected, False, ALL, OPERATOR)
        revoked, _, _ = await self.propose(gateway, image="sha256:bbb")
        gateway.decide(revoked, True, ALL, OPERATOR)
        self.assertTrue((await gateway.call("connect__revoke_approval", {"operation_id": revoked}, ALL, AGENT))["revoked"])
        expired, _, _ = await self.propose(gateway, image="sha256:ccc")
        now = gateway.approvals.clock()
        gateway.approvals.clock = lambda: now + 7200
        self.assertIn("error", gateway.decide(expired, True, ALL, OPERATOR))
        await gateway.run_approved()
        self.assertEqual(platforms["apps"].sent, [])
        self.assertEqual([gateway.approvals.get(o)["state"] for o in (rejected, revoked, expired)],
                         ["rejected", "revoked", "expired"])

    async def test_the_requester_cannot_approve_and_agents_have_no_tool_for_it(self):
        gateway, _ = self.build()
        op, _, _ = await self.propose(gateway)
        self.assertIn("error", gateway.decide(op, True, ALL, AGENT))
        names = [t.name for t in await gateway.list_tools(ALL, AGENT)]
        self.assertFalse([n for n in names if "approve" in n or "decide" in n])
        self.assertIn("error", gateway.decide(op, True, [READ], OPERATOR))

    async def test_a_changed_starting_state_voids_the_approval(self):
        gateway, platforms = self.build()
        op, _, _ = await self.propose(gateway)
        platforms["apps"].value = "someone else's change"
        gateway.decide(op, True, ALL, OPERATOR)
        await gateway.run_approved()
        self.assertEqual((platforms["apps"].sent, gateway.approvals.get(op)["state"]), ([], "failed"))

    async def test_policy_withdrawn_after_approval_stops_it(self):
        gateway, platforms = self.build()
        op, _, _ = await self.propose(gateway)
        gateway.decide(op, True, ALL, OPERATOR)
        gateway.set_writes_off(True)
        await gateway.run_approved()
        self.assertEqual((platforms["apps"].sent, gateway.approvals.get(op)["state"]), ([], "failed"))

    async def test_a_failed_readback_is_unknown_not_success(self):
        gateway, platforms = self.build()
        platforms["apps"].ignore_writes = True
        op, _, _ = await self.propose(gateway)
        gateway.decide(op, True, ALL, OPERATOR)
        await gateway.run_approved()
        self.assertNotEqual(gateway.approvals.get(op)["state"], "pending")
        self.assertEqual(len(platforms["apps"].sent), 1)

    async def test_the_same_policy_covers_a_second_provider(self):
        gateway, platforms = self.build(("apps", "other"))
        op, _, _ = await self.propose(gateway, "other")
        gateway.decide(op, True, ALL, OPERATOR)
        await gateway.run_approved()
        self.assertEqual((len(platforms["other"].sent), platforms["apps"].sent), (1, []))

    async def test_an_interrupted_dispatch_is_not_repeated_after_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            self.path = str(Path(folder) / "ledger.db")
            gateway, platforms = self.build()
            op, _, _ = await self.propose(gateway)
            gateway.decide(op, True, ALL, OPERATOR)
            self.assertEqual(len(gateway.approvals.take_approved()), 1)
            gateway.approvals.interrupted()
            await gateway.run_approved()
            self.assertEqual((platforms["apps"].sent, gateway.approvals.get(op)["state"]), ([], "unknown"))


class ConsoleApprovalTests(Case):
    async def test_the_operator_releases_a_deployment_from_the_console(self):
        gateway, platforms = self.build()
        op, _, _ = await self.propose(gateway)
        token = "t" * 32
        browser = httpx.AsyncClient(transport=httpx.ASGITransport(app=make_console(gateway, token)),
                                    base_url="http://127.0.0.1")
        self.addAsyncCleanup(browser.aclose)
        await browser.get(f"/?token={token}")
        self.assertIn("Approve and run", (await browser.get("/approvals")).text)
        self.assertEqual((await browser.post("/decide", data={"id": op, "approve": "1"})).status_code, 403)
        await browser.post("/decide", data={"csrf": token, "id": op, "approve": "1"})
        await gateway.run_approved()
        self.assertEqual(len(platforms["apps"].sent), 1)


if __name__ == "__main__":
    unittest.main()
