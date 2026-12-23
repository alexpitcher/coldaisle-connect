"""Full lifecycle and upgrade detection over real loopback MCP against the synthetic provider."""
import asyncio
import socket
import sys
import unittest
from pathlib import Path

import uvicorn

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
import reference_provider  # noqa: E402

from coldaisle_connect.config import Config  # noqa: E402
from coldaisle_connect.gateway import Gateway  # noqa: E402
from coldaisle_connect.operator import doctor, inspect_backend  # noqa: E402
from coldaisle_connect.profiles import propose  # noqa: E402

SCOPES = ["connect.read", "connect.write"]


class ReferenceProviderTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        server = uvicorn.Server(uvicorn.Config(reference_provider.make_app(), log_level="error", access_log=False))
        task = asyncio.create_task(server.serve(sockets=[sock]))

        async def stop():
            server.should_exit = True
            await task
            sock.close()

        self.addAsyncCleanup(stop)
        while not server.started:
            await asyncio.sleep(0.02)
        self.url = f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"

    async def config(self):
        backend = {"namespace": "ref", "url": self.url, "tools": {}}
        base = {"auth": {"issuer": "https://identity.example.invalid", "jwks_url": "https://identity.example.invalid/keys",
                         "audience": "a", "resource_url": "https://mcp.example.invalid/mcp", "subjects": ["operator"]},
                "writes_enabled": True, "ledger_path": ":memory:", "backends": [backend]}
        observed = await inspect_backend(Config.model_validate(base).backends[0])
        rules = propose("generic", observed, reads=["list_widgets", "get_widget", "set_widget"])
        # A write is never admitted by the generic read profile.
        self.assertEqual([s["tool"] for s in rules["skipped"]], ["set_widget"])
        schema = next(t["schema_sha256"] for t in observed if t["name"] == "set_widget")
        rules["tools"]["list_widgets"]["correlate"] = True
        rules["tools"]["set_widget"] = {"risk": "write", "description": "Change a widget", "confirmation": "direct",
            "schema_sha256": schema, "allowed_arguments": {"id": ["w1"]}, "readback_tool": "get_widget",
            "readback_arguments_from": {"id": "/id"},
            "readback_expect": {"/widget/name": "/name", "/widget/enabled": "/enabled"}}
        backend["tools"] = rules["tools"]
        return Config.model_validate(base)

    async def test_change_undo_and_find(self):
        gateway = Gateway(await self.config())
        self.addAsyncCleanup(gateway.shutdown)
        changed = await gateway.call("ref__set_widget", {"id": "w1", "name": "second"}, SCOPES, "operator")
        self.assertFalse(changed.isError)
        undo = changed.structuredContent["operation"]["undo"]
        self.assertFalse((await gateway.call(undo["tool"], undo["arguments"], SCOPES, "operator")).isError)
        found = await gateway.call("connect__find", {"query": "02-00-00-00-00-01"}, SCOPES, "operator")
        self.assertEqual([(m["source"], m["name"]) for m in found["matches"]], [("ref__list_widgets", "first")])

    async def test_full_lifecycle_with_every_operation_admitted(self):
        base = await self.config()
        base.backends[0].tools = {}
        observed = await inspect_backend(base.backends[0])
        data = (await self.config()).model_dump()
        data["destructive_enabled"] = True
        data["backends"][0]["tools"] = propose("generic", observed, everything=True)["tools"]
        gateway = Gateway(Config.model_validate(data))
        self.addAsyncCleanup(gateway.shutdown)
        scopes = [*SCOPES, "connect.destructive"]

        async def call(name, args):
            return await gateway.call(name, args, scopes, "operator")

        self.assertFalse((await call("ref__create_widget", {"id": "w2", "name": "new"})).isError)
        self.assertFalse((await call("ref__set_widget", {"id": "w2", "enabled": True})).isError)
        self.assertTrue((await call("ref__get_widget", {"id": "w2"})).structuredContent["widget"]["enabled"])
        self.assertTrue((await call("ref__delete_widget", {"id": "w2"})).isError, "a delete must be planned")
        plan = await call("connect__plan", {"tool": "ref__delete_widget", "arguments": {"id": "w2"}})
        done = await gateway.apply(plan["operation_id"], "ref__delete_widget", {"id": "w2"}, scopes, "operator")
        self.assertFalse(done.isError)
        self.assertTrue((await call("ref__get_widget", {"id": "w2"})).isError)

    async def test_doctor_detects_an_incompatible_upgrade(self):
        config = await self.config()
        self.assertEqual((await doctor(config))["backends"][0]["status"], "ok")
        config.backends[0].tools["set_widget"].schema_sha256 = "0" * 64
        report = (await doctor(config))["backends"][0]
        self.assertEqual(report["failures"], [{"tool": "set_widget", "problem": "contract_changed_since_review"}])


class CorrelationTests(unittest.TestCase):
    def test_disagreeing_sources_are_reported_not_merged(self):
        from coldaisle_connect.correlate import conflicts, matches, records
        first = list(records({"data": [{"mac": "02:00:00:00:00:02", "name": "printer"}]}))
        second = list(records([{"mac": "020000000002", "name": "plotter"}]))
        found = [{"source": "a", **first[0]}, {"source": "b", **second[0]}]
        self.assertTrue(all(matches(r, "02:00:00:00:00:02") for r in found))
        self.assertEqual(conflicts(found)[0]["values"], {"printer": ["a"], "plotter": ["b"]})


if __name__ == "__main__":
    unittest.main()
