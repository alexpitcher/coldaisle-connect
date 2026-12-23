"""Target boundaries, grants, drift and awkward outcomes."""
from mcp import types

from coldaisle_connect.gateway import Gateway, undo_recipe

from test_change_safety import SCOPES, Base, config


class TargetBoundaryTests(Base):
    async def refused(self, args, subject="operator"):
        result = await self.call("lab__rename", args, subject)
        self.assertTrue(result.isError)
        self.assertEqual(self.device.writes, [])

    async def test_another_sites_id_and_extra_or_nested_fields_are_refused(self):
        self.build()
        await self.refused({"device": "other-site-device", "label": "x"})
        await self.refused({"device": "ap", "label": {"nested": "x"}})
        await self.refused({"device": "ap", "label": "x", "site_id": "elsewhere"})

    async def test_a_revoked_grant_voids_a_reviewed_plan(self):
        self.build(confirmation="plan", grants={"operator": ["lab__*"]})
        args = {"device": "ap", "label": "new"}
        plan = await self.call("connect__plan", {"tool": "lab__rename", "arguments": args})
        self.gateway.config.auth.grants["operator"] = ["lab__show"]
        applied = await self.call("connect__apply", {"operation_id": plan["operation_id"], "tool": "lab__rename",
                                                     "arguments": args})
        self.assertTrue(applied.isError)
        self.assertEqual(self.device.writes, [])

    async def test_overlapping_grants_add_nothing_beyond_their_patterns(self):
        self.build(grants={"operator": ["lab__*", "lab__show", "*__show"], "viewer": ["*__show", "lab__sh*"]})
        self.assertFalse((await self.call("lab__rename", {"device": "ap", "label": "new"})).isError)
        self.device.writes.clear()
        await self.refused({"device": "ap", "label": "again"}, "viewer")

    async def test_a_provider_with_different_or_changed_tools_is_not_called(self):
        self.build()

        async def other_provider(cursor=None):
            return types.ListToolsResult(tools=[types.Tool(name="rename", description="Different",
                inputSchema={"type": "object", "properties": {"anything": {"type": "string"}}})])

        self.device.list_tools = other_provider
        await self.refused({"device": "ap", "label": "new"})


class AwkwardOutcomeTests(Base):
    ARGS = {"device": "ap", "label": "new"}

    async def test_partial_success_is_not_success_and_is_not_retried(self):
        self.build()
        original = self.device.call_tool

        async def partial(name, args):
            await original(name, args)
            if name == "rename":
                return types.CallToolResult(content=[], structuredContent={"success": False, "partial_success": True})
            return types.CallToolResult(content=[], structuredContent={"device": {"label": self.device.label}})

        self.device.call_tool = partial
        first = await self.call("lab__rename", self.ARGS)
        self.assertTrue(first.isError)
        self.assertEqual(first.structuredContent["operation"]["status"], "unknown")
        self.assertIn("identical write", (await self.call("lab__rename", self.ARGS)).content[0].text)
        self.assertEqual(len(self.device.writes), 1)

    def test_no_rollback_is_offered_when_the_old_value_is_unknown_or_secret(self):
        self.build()
        rule = config().backends[0].tools["rename"]
        for change in ({"field": "/label", "after": "new"}, {"field": "/label", "after": "new", "before": "[REDACTED]"}):
            self.assertIsNone(undo_recipe("lab__rename", rule, self.ARGS, [change]))
