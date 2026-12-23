import unittest
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

from mcp import types

from coldaisle_connect.gateway import Gateway, Unsupported

AP = {"model": "AP-TWO-BAND", "radios": [{"radio": "ng", "min_txpower": 6, "max_txpower": 23},
                                          {"radio": "na", "min_txpower": 6, "max_txpower": 26}]}


class RadioLimitTests(unittest.IsolatedAsyncioTestCase):
    async def check(self, reply, **args):
        gateway = object.__new__(Gateway)
        gateway.lookup = AsyncMock(return_value=types.Tool(name="radios", inputSchema={"type": "object"}))
        gateway.validate = lambda tool, rule, arguments: arguments
        session = SimpleNamespace(call_tool=AsyncMock(return_value=types.CallToolResult(
            content=[], structuredContent=reply)))
        backend = SimpleNamespace(tools={"get_device_radio": object()})
        rule = SimpleNamespace(radio_tool="get_device_radio")
        await gateway.check_radio(session, backend, rule, {"mac_address": "02:00:00:00:00:01", **args})

    async def test_a_radio_the_model_lacks_is_refused(self):
        with self.assertRaisesRegex(Unsupported, "no '6e' radio"):
            await self.check(AP, radio="6e")

    async def test_power_outside_the_radio_range_is_refused(self):
        with self.assertRaisesRegex(Unsupported, "6 to 23 dBm"):
            await self.check(AP, radio="ng", tx_power=30)

    async def test_supported_values_and_an_unreadable_list_pass(self):
        await self.check(AP, radio="na", tx_power=20)
        await self.check({"success": False}, radio="6e")
