"""Queueing, deadlines, dependencies, scheduled writes and checked names."""
import asyncio
import unittest

from mcp import types

from coldaisle_connect.gateway import empty_samples, names
from coldaisle_connect.refused import Refused

from test_change_safety import SCOPES, Base


class QueueTests(Base):
    def slow(self, seconds=0.05, **options):
        self.build(**options)
        self.running, self.peak = 0, 0
        original = self.device.call_tool

        async def delayed(name, args):
            if name != "rename":
                return await original(name, args)
            self.running += 1
            self.peak = max(self.peak, self.running)
            await asyncio.sleep(seconds)
            self.running -= 1
            return await original(name, args)

        self.device.call_tool = delayed

    async def test_writes_to_one_device_run_one_at_a_time(self):
        self.slow()
        await asyncio.gather(*(self.call("lab__rename", {"device": "ap", "label": str(i)}) for i in range(3)))
        self.assertEqual((self.peak, len(self.device.writes)), (1, 3))

    async def test_a_full_queue_sends_nothing(self):
        self.slow()
        self.gateway.config.max_running_writes = 1
        first = asyncio.create_task(self.call("lab__rename", {"device": "ap", "label": "a"}))
        await asyncio.sleep(0.01)
        second = await self.call("lab__rename", {"device": "ap", "label": "b"})
        self.assertIn("nothing was sent", second.content[0].text)
        await first
        self.assertEqual(len(self.device.writes), 1)

    async def test_a_write_past_its_deadline_is_unknown_not_retried(self):
        self.slow(seconds=1)
        self.gateway.config.timeout_seconds = 0.1
        result = await self.call("lab__rename", {"device": "ap", "label": "late"})
        self.assertEqual(result.structuredContent["operation"]["status"], "unknown")
        self.assertEqual(self.device.writes, [])


    async def test_a_restart_that_times_out_is_checked_by_reading_not_resent(self):
        """A reboot or upgrade can take effect although the reply never arrives."""
        self.build()
        original = self.device.call_tool

        async def applied_then_silent(name, args):
            reply = await original(name, args)
            if name == "rename":
                await asyncio.sleep(1)
            return reply

        self.device.call_tool = applied_then_silent
        self.gateway.config.timeout_seconds = 0.1
        args = {"device": "ap", "label": "upgraded"}
        first = (await self.call("lab__rename", args)).structuredContent["operation"]
        self.assertEqual(first["status"], "unknown")
        again = await self.call("lab__rename", args)
        self.assertTrue(again.isError)
        self.assertEqual(len(self.device.writes), 1)
        self.assertIn("upgraded", (await self.call("lab__show", {"device": "ap"})).content[0].text)


    async def test_a_provider_refusal_does_not_block_the_next_attempt(self):
        """A guard that fired before any change is a failure, not an unknown outcome."""
        self.build()
        original, refuse = self.device.call_tool, [True]

        async def guarded(name, args):
            if name == "rename" and refuse:
                refuse.pop()
                return types.CallToolResult(isError=True, content=[types.TextContent(
                    type="text", text=str(Refused("the network is still plugged in")))])
            return await original(name, args)

        self.device.call_tool = guarded
        args = {"device": "ap", "label": "after"}
        first = await self.call("lab__rename", args)
        self.assertEqual(first.structuredContent["operation"]["status"], "failed")
        self.assertFalse((await self.call("lab__rename", args)).isError)
        self.assertEqual(len(self.device.writes), 1)


class ScheduleTests(Base):
    async def test_a_scheduled_write_runs_once_when_due(self):
        self.build()
        now = [1000.0]
        self.gateway.ledger.clock = lambda: now[0]
        await self.call("connect__schedule", {"tool": "lab__rename", "arguments": {"device": "ap", "label": "back"},
                                              "minutes": 5})
        await self.gateway.run_due()
        self.assertEqual(self.device.writes, [])
        now[0] += 301
        await self.gateway.run_due()
        await self.gateway.run_due()
        self.assertEqual(len(self.device.writes), 1)
        self.assertEqual((await self.call("connect__scheduled", {}))["scheduled"][0]["state"], "done")

    async def test_cancelled_and_revoked_jobs_do_not_write(self):
        self.build(grants={"operator": ["lab__*"]})
        job = {"tool": "lab__rename", "arguments": {"device": "ap", "label": "x"}, "minutes": 1}
        first = await self.call("connect__schedule", job)
        await self.call("connect__cancel_scheduled", {"id": first["id"]})
        await self.call("connect__schedule", job)
        self.gateway.config.auth.grants["operator"] = ["lab__show"]
        self.gateway.ledger.clock = lambda: 10**12
        await self.gateway.run_due()
        self.assertEqual(self.device.writes, [])

    async def test_a_planned_write_cannot_be_scheduled_without_its_plan(self):
        self.build(confirmation="plan")
        args = {"device": "ap", "label": "new"}
        job = {"tool": "lab__rename", "arguments": args, "minutes": 1}
        self.assertTrue((await self.call("connect__schedule", job)).isError)
        plan = await self.call("connect__plan", {"tool": "lab__rename", "arguments": args})
        self.assertFalse(isinstance(await self.call("connect__schedule", {**job, "operation_id": plan["operation_id"]}),
                                    types.CallToolResult))
        start = self.gateway.ledger.clock()
        self.gateway.ledger.clock = lambda: start + 61
        await self.gateway.run_due()
        self.assertEqual(len(self.device.writes), 1)

    async def test_a_dependent_plan_waits_for_success(self):
        self.build(confirmation="plan")
        args = {"device": "ap", "label": "new"}
        plan = await self.call("connect__plan", {"tool": "lab__rename", "arguments": args})
        refused = await self.call("connect__apply", {"operation_id": plan["operation_id"], "tool": "lab__rename",
                                                     "arguments": args, "after": plan["operation_id"]})
        self.assertTrue(refused.isError)
        self.assertEqual(self.device.writes, [])


class NameTests(unittest.TestCase):
    def test_lists_and_empty_series(self):
        self.assertEqual(names({"result": {"bytes": 1, "rssi": 2}}), {"bytes", "rssi"})
        self.assertEqual(names([{"key": "a"}, {"name": "b"}]), {"a", "b"})
        self.assertTrue(empty_samples({"start": 1, "results": {"rssi": [None, None]}}))
        self.assertFalse(empty_samples({"results": [1, None]}))
        self.assertFalse(empty_samples({"results": []}))


class ChoiceTests(Base):
    async def test_a_misspelt_name_is_refused_with_suggestions(self):
        self.build()
        rule = self.gateway.routes["lab__show"][2]
        calls = []
        original = self.device.call_tool

        async def listing(name, args):
            calls.append(name)
            if name == "show" and args.get("device") == "ap":
                return types.CallToolResult(content=[], structuredContent={"result": {"rssi": "signal"}})
            return await original(name, args)

        self.device.call_tool = listing
        rule.choices_tool, rule.choices_arguments, rule.choices_argument = "show", {"device": "ap"}, "/device"
        result = await self.gateway.call("lab__show", {"device": "rsi"}, SCOPES, "operator")
        self.assertIn("rssi", result.content[0].text)
        self.assertEqual(calls, ["show"])


class LockTests(Base):
    async def test_different_devices_do_not_share_a_queue(self):
        self.build()
        one = self.gateway.target_lock("lab__rename", {"device_mac": "02:00:00:00:00:01"})
        two = self.gateway.target_lock("lab__rename", {"device_mac": "02:00:00:00:00:02"})
        self.assertIsNot(one, two)
        self.assertIs(one, self.gateway.target_lock("lab__rename", {"device_mac": "02:00:00:00:00:01"}))


class RebootTimeoutTests(Base):
    async def test_a_lost_reply_is_checked_by_reading_the_device_not_by_resending(self):
        self.build(confirmation="plan")
        self.gateway.routes["lab__rename"][2].risk = "destructive"
        self.gateway.config.destructive_enabled = True
        original = self.device.call_tool

        async def reboots_then_times_out(name, args):
            result = await original(name, args)
            if name == "rename":
                raise TimeoutError
            return result

        self.device.call_tool = reboots_then_times_out
        scopes = [*SCOPES, "connect.destructive"]
        args = {"device": "ap", "label": "rebooted"}
        plan = await self.gateway.call("connect__plan", {"tool": "lab__rename", "arguments": args}, scopes, "operator")
        done = await self.gateway.apply(plan["operation_id"], "lab__rename", args, scopes, "operator")
        self.assertEqual(done.structuredContent["operation"]["status"], "unknown")
        again = await self.gateway.apply(plan["operation_id"], "lab__rename", args, scopes, "operator")
        self.assertTrue(again.isError)
        seen = await self.gateway.call("lab__show", {"device": "ap"}, scopes, "operator")
        self.assertEqual(seen.structuredContent["device"]["label"], "rebooted")
        self.assertEqual(len(self.device.writes), 1)
