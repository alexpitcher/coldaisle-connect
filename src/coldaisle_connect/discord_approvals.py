"""Approve or deny held changes from a Discord direct message.

A bot, connecting outwards only, sends the operator each pending request with two buttons, records the
decision in the gateway's own store (the gateway service then runs what was released) and edits the
same message with the outcome. Only the configured Discord user can press them. It opens no port.
"""
import argparse
import asyncio
import json
import logging
import os
from pathlib import Path

import httpx
import websockets

from .config import load
from .gateway import Gateway
from .ledger import Ledger
from .local import ACTOR, scopes

LOG = logging.getLogger("coldaisle.approvals")
API = "https://discord.com/api/v10"
GATEWAY = "wss://gateway.discord.gg/?v=10&encoding=json"
PREFIX = "connect"
ROOM = 1500  # characters of detail shown in the message; longer plans are attached whole
HEADINGS = {"pending": "Approval needed", "approved": "Approved, starting", "dispatched": "Approved, running",
            "succeeded": "Done", "failed": "Approved, but it failed", "unknown": "Approved, outcome unknown",
            "rejected": "Denied", "revoked": "Withdrawn by the agent", "expired": "Expired, not run"}


def buttons(op):
    return [{"type": 1, "components": [
        {"type": 2, "style": 3, "label": "Approve", "custom_id": f"{PREFIX}:approve:{op}"},
        {"type": 2, "style": 4, "label": "Deny", "custom_id": f"{PREFIX}:deny:{op}"}]}]


def message(item):
    """The Discord message for one request, and the full plan when it does not fit in it."""
    plan = item["plan"]
    detail = json.dumps({k: plan[k] for k in ("arguments", "changes") if k in plan}, indent=1, default=str)
    detail = detail.replace("```", "'''")
    attachment = None
    if len(detail) > ROOM:
        attachment, detail = detail, detail[:ROOM] + "\n... cut off here; the whole plan is attached"
    state = item["state"]
    lines = [f"**{HEADINGS.get(state, state)}**: `{item['tool']}` ({plan.get('risk', 'write')})", f"```json\n{detail}\n```"]
    if state == "pending":
        lines.append(f"Expires <t:{int(item['expires'])}:R>.")
    elif item["note"]:
        lines.append(item["note"][:200])
    return {"content": "\n".join(lines), "components": buttons(item["id"]) if state == "pending" else [],
            "allowed_mentions": {"parse": []}}, attachment


class Bot:
    def __init__(self, gateway, operator_id, http, state_path):
        self.gateway, self.operator, self.http, self.path = gateway, str(operator_id), http, Path(state_path)
        self.sent = json.loads(self.path.read_text()) if self.path.exists() else {}
        self.channel = None

    def save(self):
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(self.sent))
        os.replace(temporary, self.path)

    async def request(self, method, path, **kwargs):
        reply = await self.http.request(method, path, **kwargs)
        reply.raise_for_status()
        return reply.json() if reply.content else {}

    async def sync(self):
        """Send new requests and bring earlier messages up to date. A failure is retried next pass."""
        for item in self.gateway.approvals.listing():
            known = self.sent.get(item["id"])
            if known and known["state"] == item["state"]:
                continue
            if not known and item["state"] != "pending":
                continue
            body, attachment = message(item)
            try:
                if not self.channel:
                    self.channel = (await self.request("POST", "/users/@me/channels",
                                                       json={"recipient_id": self.operator}))["id"]
                if known:
                    await self.request("PATCH", f"/channels/{self.channel}/messages/{known['message']}", json=body)
                    known["state"] = item["state"]
                else:
                    extra = ({"data": {"payload_json": json.dumps(body)},
                              "files": {"files[0]": ("plan.json", attachment.encode(), "application/json")}}
                             if attachment else {"json": body})
                    posted = await self.request("POST", f"/channels/{self.channel}/messages", **extra)
                    self.sent[item["id"]] = {"message": posted["id"], "state": item["state"]}
                self.save()
            except Exception as error:
                LOG.warning("could not update request %s: %s", item["id"], type(error).__name__)

    def interaction(self, event):
        """The reply to one button press. Anything that is not ours is left alone."""
        parts = str(event.get("data", {}).get("custom_id", "")).split(":")
        if event.get("type") != 3 or len(parts) != 3 or parts[0] != PREFIX:
            return None

        def only_you(text):
            return {"type": 4, "data": {"content": text, "flags": 64}}

        user = (event.get("member") or {}).get("user") or event.get("user") or {}
        action, op = parts[1], parts[2]
        if str(user.get("id")) != self.operator or action not in ("approve", "deny"):
            LOG.warning("refused a button press from user %s", user.get("id"))
            return only_you("You are not allowed to decide this.")
        result = self.gateway.decide(op, action == "approve", scopes(self.gateway.config), ACTOR)
        if "error" in result:
            return only_you(f"Nothing changed: {result['error']}.")
        self.gateway.approvals.record(op, f"discord:{self.operator}", f"{result['approval']}-by")
        item = next(i for i in self.gateway.approvals.listing() if i["id"] == op)
        return {"type": 7, "data": message(item)[0]}

    async def listen(self, token, url=GATEWAY):
        """One Discord gateway session. Returns when it drops; the caller reconnects."""
        async with websockets.connect(url, max_size=2**22) as socket:
            interval = json.loads(await socket.recv())["d"]["heartbeat_interval"] / 1000
            sequence, acknowledged = None, True

            async def heartbeat():
                nonlocal acknowledged
                while acknowledged:
                    acknowledged = False
                    await socket.send(json.dumps({"op": 1, "d": sequence}))
                    await asyncio.sleep(interval)
                await socket.close()  # the last one went unanswered: the connection is dead

            await socket.send(json.dumps({"op": 2, "d": {"token": token, "intents": 0, "properties": {
                "os": "linux", "browser": "coldaisle-connect", "device": "coldaisle-connect"}}}))
            beat = asyncio.create_task(heartbeat())
            try:
                async for raw in socket:
                    packet = json.loads(raw)
                    sequence = packet.get("s") or sequence
                    if packet["op"] == 11:
                        acknowledged = True
                    elif packet["op"] in (7, 9):
                        return
                    elif packet["op"] == 1:
                        await socket.send(json.dumps({"op": 1, "d": sequence}))
                    elif packet.get("t") == "INTERACTION_CREATE":
                        event = packet["d"]
                        try:
                            reply = self.interaction(event)
                            if reply:
                                await self.request("POST", f"/interactions/{event['id']}/{event['token']}/callback",
                                                   json=reply)
                        except Exception as error:
                            LOG.warning("button press not handled: %s", type(error).__name__)
            finally:
                beat.cancel()


def decision_gateway(path):
    """A gateway for deciding only. It reads and writes the approval store and nothing else: holding
    either operation ledger for as long as the bot runs would stop the service or the local CLI."""
    return Gateway(load(path), ledger=Ledger(":memory:"))


async def serve(config, token, operator_id, state_path):
    gateway = decision_gateway(config)
    headers = {"Authorization": f"Bot {token}", "User-Agent": "DiscordBot (coldaisle-connect, 1)"}
    try:
        async with httpx.AsyncClient(base_url=API, headers=headers, timeout=15) as http:
            bot = Bot(gateway, operator_id, http, state_path)

            async def watch():
                while True:
                    await bot.sync()
                    await asyncio.sleep(3)

            async def connected():
                while True:
                    try:
                        await bot.listen(token)
                    except Exception as error:
                        LOG.warning("Discord connection lost: %s", type(error).__name__)
                    # Discord limits how often a bot may sign in, so do not hammer it.
                    await asyncio.sleep(15)

            await asyncio.gather(watch(), connected())
    finally:
        await gateway.shutdown()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--operator-id", required=True, help="the only Discord user ID that may decide")
    parser.add_argument("--state", default="/var/lib/coldaisle-connect/discord-messages.json")
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING)
    if not args.operator_id.isdigit():
        raise SystemExit("--operator-id must be a numeric Discord user ID")
    asyncio.run(serve(args.config, Path(args.token_file).read_text().strip(), args.operator_id, args.state))


if __name__ == "__main__":
    main()
