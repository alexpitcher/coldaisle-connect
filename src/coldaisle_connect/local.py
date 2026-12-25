"""Run tools on the gateway host itself, with no token, identity provider or tunnel.

Access control is the operating system: only an account that can read the private
configuration and backend credentials can use this. Policies still apply, and
operations are recorded in a separate ledger beside the service ledger.
"""
import json
import sqlite3
import time
from pathlib import Path

from .config import load
from .gateway import Gateway
from .ledger import Ledger

ACTOR = "local-operator"
LEDGER_WAIT_SECONDS = 60


def open_gateway(path):
    config = load(path)
    ledger_path = config.ledger_path if config.ledger_path == ":memory:" else f"{config.ledger_path}.local"
    return Gateway(config, ledger=Ledger(ledger_path, wait=LEDGER_WAIT_SECONDS))


def scopes(config):
    return [config.auth.read_scope, config.auth.write_scope, config.auth.destructive_scope]


async def list_tools(path):
    gateway = open_gateway(path)
    try:
        allowed = scopes(gateway.config)
        direct = [t.model_dump(mode="json", exclude_none=True) for t in await gateway.list_tools(allowed)]
        return {"tools": direct, "plan_required": (await gateway.write_catalog(allowed))["tools"]}
    finally:
        await gateway.shutdown()


async def call(path, name, arguments, confirmed):
    gateway = open_gateway(path)
    try:
        allowed = scopes(gateway.config)
        route = gateway.routes.get(name)
        if route and route[2].risk != "read":
            if not confirmed:
                return {"error": "this changes live equipment; review the arguments, then repeat with --yes"}, 1
            if gateway.planned(name):
                plan = await gateway.call("connect__plan", {"tool": name, "arguments": arguments}, allowed, ACTOR)
                if not isinstance(plan, dict):
                    return plan.model_dump(mode="json", exclude_none=True), 1
                result = await gateway.apply(plan["operation_id"], name, arguments, allowed, ACTOR)
                return result.model_dump(mode="json", exclude_none=True), int(result.isError)
        result = await gateway.call(name, arguments, allowed, ACTOR)
        if isinstance(result, dict):
            return result, 0
        return result.model_dump(mode="json", exclude_none=True), int(result.isError)
    finally:
        await gateway.shutdown()


async def approvals(path, action, request=None):
    gateway = open_gateway(path)
    try:
        if action == "approvals":
            return {"requests": gateway.approvals.listing()}, 0
        result = gateway.decide(request, action == "approve", scopes(gateway.config), ACTOR)
        return result, int("error" in result)
    finally:
        await gateway.shutdown()


def history(path, limit=50):
    """Read both ledgers without taking the service's lock."""
    base = load(path).ledger_path
    rows = []
    for source, ledger in (("service", base), ("local", f"{base}.local")):
        if not Path(ledger).exists():
            continue
        db = sqlite3.connect(f"{Path(ledger).resolve().as_uri()}?mode=ro", uri=True)
        try:
            for row in db.execute("SELECT id,tool,state,updated,note FROM operations ORDER BY updated DESC LIMIT ?", (limit,)):
                rows.append({"source": source, "id": row[0], "tool": row[1], "state": row[2],
                             "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(row[3])), "note": row[4]})
        finally:
            db.close()
    return sorted(rows, key=lambda r: r["updated"], reverse=True)[:limit]
