"""A person can do, review and undo a change in the browser, under the same rules as anyone else."""
import os
import tempfile
import unittest

import httpx

from coldaisle_connect.console import make_console
from coldaisle_connect.ledger import Ledger

from test_change_safety import Base

TOKEN = "t" * 32


class ConsoleTests(Base):
    async def browser(self):
        self.build()
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=make_console(self.gateway, TOKEN)),
                                   base_url="http://127.0.0.1")
        self.addAsyncCleanup(client.aclose)
        await client.get(f"/?token={TOKEN}")
        return client

    async def page(self, client, path, data=None):
        if data is None:
            return (await client.get(path)).text
        return (await client.post(path, data={"csrf": TOKEN, **data})).text

    async def test_review_send_and_undo_without_an_agent(self):
        client = await self.browser()
        self.assertIn("lab__rename", await self.page(client, "/"))
        review = await self.page(client, "/tool/lab__rename", {"f:device": '"ap"', "f:label": "new"})
        self.assertIn("Send this change", review)
        self.assertEqual(self.device.writes, [])
        sent = await self.page(client, "/apply", {"tool": "lab__rename", "arguments": '{"device": "ap", "label": "new"}',
                                                  "plan": ""})
        self.assertIn("Undo", sent)
        self.assertEqual(self.device.label, "new")

    async def test_the_same_refusals_as_any_caller_and_the_off_switch(self):
        client = await self.browser()
        await client.post("/writes", data={"csrf": TOKEN, "off": "1"})
        self.assertIn("not available", (await self.page(client, "/tool/lab__rename")).lower())
        self.assertTrue((await self.call("lab__rename", {"device": "ap", "label": "x"})).isError)
        await client.post("/writes", data={"csrf": TOKEN, "off": ""})
        self.assertIn("Review", await self.page(client, "/tool/lab__rename"))

    async def test_no_token_wrong_host_or_missing_csrf(self):
        client = await self.browser()
        self.assertEqual((await client.post("/writes", data={"off": "1"})).status_code, 403)
        self.assertEqual((await client.get("/", headers={"host": "attacker.example"})).status_code, 400)
        client.cookies.clear()
        self.assertEqual((await client.get("/")).status_code, 401)


class ConsoleLockTests(unittest.TestCase):
    def test_an_open_console_leaves_the_ledger_free_for_the_command_line(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "ops.db")
            console_side = Ledger(path)
            with self.assertRaises(BlockingIOError):
                Ledger(path)
            console_side.lend()
            other = Ledger(path)
            with self.assertRaises(BlockingIOError):
                console_side.reclaim(0)
            os.close(other.lock_fd)
            console_side.reclaim(0)
