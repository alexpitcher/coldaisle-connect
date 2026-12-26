"""Discord buttons: only the operator decides, each request is shown once, and the outcome is reported."""
import json
import tempfile
from pathlib import Path

import httpx
import websockets

from coldaisle_connect.discord_approvals import Bot, decision_gateway, message
from coldaisle_connect.local import open_gateway
from test_approvals import Case

OWNER = "1111"


class DiscordApprovalTests(Case):
    async def bot(self, gateway):
        self.calls = []

        def answer(request):
            self.calls.append((request.method, request.url.path, request.content))
            return httpx.Response(200, json={"id": "chan" if request.url.path.endswith("channels") else "msg"})

        http = httpx.AsyncClient(transport=httpx.MockTransport(answer), base_url="https://discord.invalid")
        self.addAsyncCleanup(http.aclose)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state_file = Path(folder.name) / "messages.json"
        return Bot(gateway, OWNER, http, self.state_file)

    def press(self, op, action="approve", user=OWNER):
        return {"type": 3, "user": {"id": user}, "data": {"custom_id": f"connect:{action}:{op}"}}

    async def test_a_request_is_sent_once_approved_by_button_and_its_outcome_shown(self):
        gateway, platforms = self.build()
        op, _, _ = await self.propose(gateway)
        bot = await self.bot(gateway)
        await bot.sync()
        await bot.sync()
        posts = [c for c in self.calls if c[1].endswith("/messages")]
        self.assertEqual(len(posts), 1)
        body = json.loads(posts[0][2])
        self.assertIn("sha256:aaa", body["content"])
        self.assertEqual([b["label"] for b in body["components"][0]["components"]], ["Approve", "Deny"])
        reply = bot.interaction(self.press(op))
        self.assertEqual((reply["type"], reply["data"]["components"]), (7, []))
        await gateway.run_approved()
        self.assertEqual(len(platforms["apps"].sent), 1)
        await bot.sync()
        method, path, content = self.calls[-1]
        self.assertEqual((method, path.rsplit("/", 1)[1]), ("PATCH", "msg"))
        self.assertTrue(json.loads(content)["content"].startswith("**Done**"))
        self.assertEqual(json.loads(self.state_file.read_text())[op]["state"], "succeeded")
        self.assertEqual(bot.interaction(self.press(op))["data"]["flags"], 64)

    async def test_deny_and_strangers_never_run_anything(self):
        gateway, platforms = self.build()
        op, _, _ = await self.propose(gateway)
        bot = await self.bot(gateway)
        self.assertEqual(bot.interaction(self.press(op, user="2222"))["data"]["flags"], 64)
        self.assertEqual(gateway.approvals.get(op)["state"], "pending")
        self.assertIsNone(bot.interaction({"type": 3, "user": {"id": OWNER}, "data": {"custom_id": "yt:job:1:cancel"}}))
        bot.interaction(self.press(op, "deny"))
        await gateway.run_approved()
        self.assertEqual((gateway.approvals.get(op)["state"], platforms["apps"].sent), ("rejected", []))

    async def test_a_button_press_over_the_connection_is_answered(self):
        gateway, _ = self.build()
        op, _, _ = await self.propose(gateway)
        bot = await self.bot(gateway)
        seen = []

        async def discord(socket):
            await socket.send(json.dumps({"op": 10, "d": {"heartbeat_interval": 60000}}))
            while (packet := json.loads(await socket.recv()))["op"] != 2:
                pass
            seen.append(packet["d"])
            await socket.send(json.dumps({"op": 0, "s": 1, "t": "INTERACTION_CREATE",
                                          "d": {"id": "9", "token": "tok", **self.press(op)}}))
            await socket.send(json.dumps({"op": 7}))

        async with websockets.serve(discord, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            await bot.listen("secret", f"ws://127.0.0.1:{port}")
        self.assertEqual((seen[0]["token"], seen[0]["intents"]), ("secret", 0))
        self.assertEqual(self.calls[-1][1], "/interactions/9/tok/callback")
        self.assertEqual(gateway.approvals.get(op)["state"], "approved")

    async def test_a_running_bot_leaves_the_service_and_local_cli_usable(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = str(Path(folder.name) / "operations.db")
        service, _ = self.build()
        config = Path(folder.name) / "config.json"
        config.write_text(service.config.model_dump_json())
        op, _, _ = await self.propose(service)
        bot_side = decision_gateway(str(config))
        self.addAsyncCleanup(bot_side.shutdown)
        local = open_gateway(str(config))
        self.addAsyncCleanup(local.shutdown)
        self.assertEqual(bot_side.approvals.get(op)["state"], "pending")

    def test_a_long_plan_is_attached_whole_not_silently_cut(self):
        item = {"id": "x", "tool": "apps__deploy", "state": "pending", "expires": 0, "note": "",
                "plan": {"risk": "write", "arguments": {"compose": "v" * 5000}}}
        body, attachment = message(item)
        self.assertLess(len(body["content"]), 2000)
        self.assertIn("attached", body["content"])
        self.assertIn("v" * 5000, attachment)
