import unittest
from contextlib import asynccontextmanager

from mcp import types

from coldaisle_connect.config import Config, Rule
from coldaisle_connect.gateway import Gateway, redact, result_data, sanitize, select
from coldaisle_connect.policy import fingerprint

SCOPES = ["connect.read", "connect.write", "connect.destructive"]


def tool(name, read=False):
    return types.Tool(name=name, description="Upstream", inputSchema={"type": "object",
        "properties": {"device": {"type": "string"}, "label": {"type": "string"}}, "required": ["device"]},
        annotations=types.ToolAnnotations(readOnlyHint=read))


class Device:
    """A synthetic provider holding one device's label."""
    def __init__(self):
        self.label, self.writes, self.ignore_writes = "old", [], False

    async def list_tools(self, cursor=None):
        return types.ListToolsResult(tools=[tool("show", True), tool("rename")])

    async def call_tool(self, name, args):
        if name == "rename":
            self.writes.append(args)
            if not self.ignore_writes:
                self.label = args["label"]
        return types.CallToolResult(content=[], structuredContent={"device": {"label": self.label}})


def config(confirmation="direct", grants=None, writes=True):
    return Config.model_validate({
        "auth": {"issuer": "https://identity.example.invalid", "jwks_url": "https://identity.example.invalid/keys",
                 "audience": "a", "resource_url": "https://mcp.example.invalid/mcp", "subjects": ["operator", "viewer"],
                 **({"grants": grants} if grants else {})},
        "writes_enabled": writes, "ledger_path": ":memory:",
        "backends": [{"namespace": "lab", "url": "http://127.0.0.1:9000/mcp", "tools": {
            "show": {"risk": "read", "description": "Read"},
            "rename": {"risk": "write", "description": "Rename", "confirmation": confirmation,
                       "schema_sha256": fingerprint(tool("rename")), "allowed_arguments": {"device": ["ap"]},
                       "readback_tool": "show", "readback_arguments_from": {"device": "/device"},
                       "readback_expect": {"/device/label": "/label"}}}}]})


class Base(unittest.IsolatedAsyncioTestCase):
    def build(self, **options):
        self.device = Device()

        @asynccontextmanager
        async def connector(*args):
            yield self.device

        self.gateway = Gateway(config(**options), connector)
        self.addAsyncCleanup(self.gateway.shutdown)

    async def call(self, name, args, subject="operator"):
        return await self.gateway.call(name, args, SCOPES, subject)


class ChangeSafetyTests(Base):
    async def test_write_reports_previous_value_and_the_undo_restores_it(self):
        self.build()
        result = await self.call("lab__rename", {"device": "ap", "label": "new"})
        operation = result.structuredContent["operation"]
        self.assertEqual(operation["changes"], [{"field": "/label", "after": "new", "before": "old"}])
        undo = operation["undo"]
        self.assertFalse((await self.call(undo["tool"], undo["arguments"])).isError)
        self.assertEqual(self.device.label, "old")

    async def test_unapplied_write_is_unknown_and_has_no_false_success(self):
        self.build()
        self.device.ignore_writes = True
        result = await self.call("lab__rename", {"device": "ap", "label": "new"})
        self.assertTrue(result.isError)
        self.assertEqual(result.structuredContent["operation"]["status"], "unknown")

    async def test_plan_is_void_when_the_device_changed_since(self):
        self.build(confirmation="plan")
        args = {"device": "ap", "label": "new"}
        plan = await self.call("connect__plan", {"tool": "lab__rename", "arguments": args})
        self.assertEqual(plan["changes"][0]["before"], "old")
        self.device.label = "changed-elsewhere"
        applied = await self.call("connect__apply", {"operation_id": plan["operation_id"], "tool": "lab__rename", "arguments": args})
        self.assertTrue(applied.isError)
        self.assertEqual(self.device.writes, [])


class GrantAndCapabilityTests(Base):
    async def test_grants_narrow_a_subject_everywhere(self):
        self.build(grants={"viewer": ["lab__show"]})
        names = [t.name for t in await self.gateway.list_tools(SCOPES, "viewer")]
        self.assertIn("lab__show", names)
        self.assertNotIn("lab__rename", names)
        self.assertTrue((await self.call("lab__rename", {"device": "ap", "label": "x"}, "viewer")).isError)
        self.assertEqual(self.device.writes, [])
        listed = await self.call("connect__capabilities", {}, "viewer")
        self.assertEqual([row["tool"] for row in listed["tools"]], ["lab__show"])

    async def test_capabilities_explain_why_a_write_is_unavailable(self):
        self.build(writes=False)
        rows = {row["tool"]: row for row in (await self.call("connect__capabilities", {}))["tools"]}
        self.assertEqual(rows["lab__rename"]["reason"], "writes_disabled")
        self.assertTrue(rows["lab__show"]["available"])

    async def test_capabilities_report_contract_drift(self):
        self.build()
        self.gateway.config.backends[0].tools["rename"].schema_sha256 = "0" * 64
        rows = {row["tool"]: row for row in (await self.call("connect__capabilities", {}))["tools"]}
        self.assertEqual(rows["lab__rename"]["reason"], "contract_changed_since_review")

    def test_grants_may_not_name_unknown_subjects(self):
        with self.assertRaises(ValueError):
            config(grants={"stranger": ["*"]})


class StringWrappedResultTests(unittest.TestCase):
    """Some servers return JSON as a string under "result"."""
    def reply(self, value):
        import json
        return types.CallToolResult(content=[], structuredContent={"result": json.dumps(value)})

    def test_secrets_inside_the_string_are_still_redacted(self):
        out = sanitize(self.reply([{"name": "n", "x_passphrase": "hunter2"}]), Rule(risk="read", description="d"))
        self.assertEqual(out.structuredContent, {"result": [{"name": "n", "x_passphrase": "[REDACTED]"}]})
        self.assertNotIn("hunter2", out.content[0].text)

    def test_readback_selects_exactly_one_item(self):
        rows = result_data(self.reply([{"mac": "AA", "name": "one"}, {"mac": "BB", "name": "two"}]))
        self.assertEqual(select(rows, {"mac": "/device_mac"}, {"device_mac": "bb"})["name"], "two")
        for wanted in ("cc",):
            with self.assertRaises(ValueError):
                select(rows, {"mac": "/device_mac"}, {"device_mac": wanted})
        with self.assertRaises(ValueError):
            select({"result": rows["result"] * 2}, {"mac": "/device_mac"}, {"device_mac": "aa"})


class ErrorDetailTests(unittest.TestCase):
    def error(self, text, risk="write"):
        rule = Rule(risk=risk, description="d", schema_sha256="0" * 64)
        result = types.CallToolResult(isError=True, content=[types.TextContent(type="text", text=text)])
        return sanitize(result, rule).content[0].text

    def test_agents_get_the_full_provider_error_for_writes_too(self):
        detail = "api.err.InvalidObject: port 22 of 01234567-89ab-cdef-0123-456789abcdef " + "x " * 600
        self.assertIn(detail.strip(), self.error(detail))

    def test_secret_values_are_removed_but_the_message_survives(self):
        out = self.error("login failed password=hunter2 Authorization: Bearer abc.def, token is invalid "
                         "key AbCdEfGh1234567890AbCdEfGh1234567890")
        for secret in ("hunter2", "abc.def", "AbCdEfGh1234567890"):
            self.assertNotIn(secret, out)
        self.assertIn("login failed", out)
        self.assertIn("token is invalid", out)


class RedactionTests(unittest.TestCase):
    def test_private_keys_inside_text_are_removed(self):
        blob = {"configuration": "[Interface]\n-----BEGIN PRIVATE KEY-----\nabc"}
        self.assertEqual(redact(blob), {"configuration": "[REDACTED]"})


if __name__ == "__main__":
    unittest.main()
