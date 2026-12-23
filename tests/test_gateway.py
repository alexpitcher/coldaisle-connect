import unittest
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
from mcp import types, ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server.auth.provider import AccessToken

from coldaisle_connect.config import Config, Rule
from coldaisle_connect.gateway import Gateway, sanitize
from coldaisle_connect.policy import fingerprint
from coldaisle_connect.__main__ import make_app


def configuration():
    return Config.model_validate({
        "auth": {"issuer": "https://identity.example.invalid", "jwks_url": "https://identity.example.invalid/keys",
                 "audience": "https://mcp.example.invalid/mcp", "resource_url": "https://mcp.example.invalid/mcp",
                 "subjects": ["operator"]},
        "writes_enabled": True, "ledger_path": ":memory:",
        "backends": [{"namespace": "network", "url": "http://127.0.0.1:9000/mcp", "tools": {
            "status": {"risk": "read", "description": "Read a device"},
            "restart": {"risk": "write", "description": "Restart designated device", "confirmation": "direct", "schema_sha256": fingerprint(tool("restart")),
                        "fixed_arguments": {"site": "lab"}, "allowed_arguments": {"device": ["test-ap"]}},
            "erase": {"risk": "destructive", "description": "Erase device", "schema_sha256": fingerprint(tool("erase"))}
        }}]
    })


def tool(name, read=False):
    return types.Tool(name=name, description="Upstream", inputSchema={"type":"object",
        "properties":{"device":{"type":"string"}, "site":{"type":"string"}}, "required":["device","site"]},
        annotations=types.ToolAnnotations(readOnlyHint=read))


class Session:
    def __init__(self):
        self.calls = []
    async def list_tools(self, cursor=None):
        return types.ListToolsResult(tools=[tool("status", True), tool("restart"), tool("erase"), tool("unlisted")])
    async def call_tool(self, name, args):
        self.calls.append((name, args))
        return types.CallToolResult(content=[], structuredContent={"ok": True, "wifi_psk": "not-for-chat"})


class FakeVerifier:
    async def verify_token(self, token):
        if token == "reader":
            return AccessToken(token=token, client_id="test", subject="operator", scopes=["connect.read"])
        if token == "writer":
            return AccessToken(token=token, client_id="test", subject="operator", scopes=["connect.read","connect.write"])
        return None


class PolicyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.session = Session()
        @asynccontextmanager
        async def connector(*args):
            yield self.session
        self.connector = connector
        self.config = configuration()
        self.gateway = Gateway(self.config, connector)
        self.read = ["connect.read"]
        self.write = self.read + ["connect.write"]

    async def asyncTearDown(self):
        await self.gateway.shutdown()

    async def test_discovery(self):
        self.assertEqual([t.name for t in await self.gateway.list_tools(self.read) if not t.name.startswith("connect__")], ["network__status"])
        self.assertEqual([t.name for t in await self.gateway.list_tools(self.write) if not t.name.startswith("connect__")], ["network__status","network__restart"])

    async def test_write_and_redaction(self):
        result = await self.gateway.call("network__restart", {"device": "test-ap"}, self.write, "operator")
        self.assertFalse(result.isError)
        self.assertEqual(self.session.calls, [("restart", {"device":"test-ap","site":"lab"})])
        self.assertEqual(result.structuredContent["result"]["wifi_psk"], "[REDACTED]")

    async def test_denied_calls_never_forward(self):
        for name, args, scopes in [
            ("network__restart", {"device":"test-ap"}, self.read),
            ("network__restart", {"device":"other-ap"}, self.write),
            ("network__restart", {"device":"test-ap","site":"other"}, self.write),
            ("network__restart", {"device":"test-ap","extra":True}, self.write),
            ("network__erase", {"device":"test-ap","site":"lab"}, self.write),
            ("network__unlisted", {}, self.write),
        ]:
            with self.subTest(name=name,args=args):
                self.assertTrue((await self.gateway.call(name,args,scopes,"operator")).isError)
        self.assertEqual(self.session.calls, [])

    async def test_global_write_switch(self):
        self.config.writes_enabled = False
        self.assertTrue((await self.gateway.call("network__restart",{"device":"test-ap"},self.write,"operator")).isError)
        self.assertEqual(self.session.calls, [])

    async def test_http_mcp_roundtrip_and_auth(self):
        app = make_app(self.config, self.connector, FakeVerifier())
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://mcp.example.invalid") as http:
                r = await http.post("/mcp",json={})
                self.assertEqual(r.status_code,401)
                http.headers["Authorization"] = "Bearer writer"
                async with streamable_http_client("https://mcp.example.invalid/mcp",http_client=http) as (read,write,_):
                    async with ClientSession(read,write) as session:
                        await session.initialize()
                        self.assertEqual({t.name for t in (await session.list_tools()).tools if not t.name.startswith("connect__")},{"network__status","network__restart"})
                        self.assertFalse((await session.call_tool("network__restart",{"device":"test-ap"})).isError)
                self.assertEqual(len(self.session.calls),1)

    def test_plain_text_and_error_fail_closed(self):
        rule = Rule(risk="read",description="test")
        self.assertTrue(sanitize(types.CallToolResult(content=[types.TextContent(type="text",text="raw")]),rule).isError)
        self.assertTrue(sanitize(types.CallToolResult(content=[],isError=True),rule).isError)

    def test_config_denies_insecure_nonlocal(self):
        data = configuration().model_dump()
        data["backends"][0]["url"] = "http://host.example.invalid/mcp"
        with self.assertRaises(ValueError):
            Config.model_validate(data)

if __name__ == "__main__":
    unittest.main()
