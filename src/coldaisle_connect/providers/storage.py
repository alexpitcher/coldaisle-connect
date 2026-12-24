"""TrueNAS and Nextcloud: capacity, disks, alerts, jobs and listed shares; full management if asked for.

With {"everything": true} in the catalogue, datasets, snapshots, shares, snapshot tasks and replication can
be listed, created, changed and deleted, and services, scrubs and tasks can be run. Accounts, API keys,
cron jobs and init scripts are not reachable. File contents, file names and listings are never reachable.

Settings: TRUENAS_URL (wss://host/api/current), TRUENAS_API_KEY, TRUENAS_CERT (optional PEM to pin),
NEXTCLOUD_URL, NEXTCLOUD_TOKEN (serverinfo token), STORAGE_CATALOGUE ({"shares": ["name"]}), MCP_PORT (8015).
"""
import asyncio
import json
import os
import ssl
import time

from .base import Api, catalogue, client, scrub, serve, spec
from ..refused import Refused

STALE_SECONDS = 36 * 3600
# What may be managed, and the middleware namespace for each.
RESOURCES = {"dataset": "pool.dataset", "snapshot": "pool.snapshot", "smb_share": "sharing.smb",
             "nfs_share": "sharing.nfs", "snapshot_task": "pool.snapshottask", "replication": "replication"}
ACTIONS = {"start_service": "service.start", "stop_service": "service.stop", "restart_service": "service.restart",
           "run_snapshot_task": "pool.snapshottask.run", "run_replication": "replication.run",
           "scrub_pool": "pool.scrub.scrub", "dismiss_alert": "alert.dismiss", "restore_alert": "alert.restore"}
MANAGED = {f"{n}.{verb}" for n in RESOURCES.values() for verb in ("query", "create", "update", "delete")}
MANAGED |= set(ACTIONS.values()) | {"pool.snapshot.rollback"}
# The only calls this provider can make.
METHODS = {"pools": "pool.query", "disks": "disk.query", "alerts": "alert.list", "jobs": "core.get_jobs",
           "snapshot_tasks": "pool.snapshottask.query", "replication": "replication.query",
           "smb": "sharing.smb.query", "nfs": "sharing.nfs.query"}


class TrueNas:
    def __init__(self, url, key, context=None, connect=None, everything=False):
        self.url, self.key, self.context, self.connect = url, key, context, connect
        self.everything = everything

    async def call(self, method, *params):
        if method not in METHODS.values() and not (self.everything and method in MANAGED):
            raise ValueError("method not permitted")
        connect = self.connect
        if connect is None:
            import websockets
            connect = websockets.connect
        options = {"ssl": self.context} if self.url.startswith("wss://") else {}
        async with asyncio.timeout(20), connect(self.url, max_size=8_000_000, **options) as socket:
            for number, (name, sent) in enumerate((("auth.login_with_api_key", [self.key]), (method, list(params))), 1):
                await socket.send(json.dumps({"jsonrpc": "2.0", "id": number, "method": name, "params": sent}))
                while True:
                    reply = json.loads(await socket.recv())
                    if reply.get("id") == number:
                        break
                if "error" in reply:
                    error = reply["error"]
                    reason = (error.get("data") or {}).get("reason") or error.get("message")
                    raise RuntimeError(f"TrueNAS {name}: {scrub(reason, 600)}")
                if number == 1 and reply["result"] is not True:
                    raise RuntimeError("TrueNAS refused the API key")
            return reply["result"]


def when(value):
    """TrueNAS times arrive as {"$date": milliseconds}."""
    return value.get("$date", 0) / 1000 if isinstance(value, dict) else None


class Storage:
    def __init__(self, truenas=None, nextcloud=None, shares=(), clock=time.time, everything=False):
        self.everything = bool(everything)
        if truenas:
            truenas.everything = self.everything
        self.truenas, self.nextcloud = truenas, nextcloud and Api(nextcloud, "Nextcloud")
        self.shares, self.clock = set(shares), clock

    def tools(self):
        out = []
        if self.truenas:
            out += [
                spec("capacity", "Each pool's size, use, health and last scrub"),
                spec("disks", "Disks with model, size and pool"),
                spec("storage_alerts", "Alerts the storage system is raising"),
                spec("storage_jobs", "Recent jobs this credential may see, including failed ones. A read-only key may see none"),
                spec("protection", "Snapshot and replication tasks, with failed or stale ones marked"),
                spec("shares", "Listed shares and whether each is enabled"),
            ]
        if self.truenas and self.everything:
            resource = {"enum": sorted(RESOURCES)}
            item = {"type": ["string", "integer"], "description": "The object's id as storage_list returns it"}
            data = {"type": "object", "description": "Fields as the TrueNAS API takes them"}
            out += [
                spec("storage_list", "Datasets, snapshots, shares, snapshot tasks or replication, with their ids",
                     ["resource"], resource=resource, name_contains={"type": "string", "maxLength": 200}),
                spec("storage_create", "Create a dataset, snapshot, share or task", ["resource", "data"], "write",
                     resource=resource, data=data),
                spec("storage_update", "Change a dataset, share or task", ["resource", "id", "data"], "write",
                     resource=resource, id=item, data=data),
                spec("storage_action", "Start or restart a service, run a task or scrub, or dismiss an alert",
                     ["action", "target"], "write", action={"enum": sorted(set(ACTIONS) - {"stop_service"})}, target=item),
                spec("storage_delete", "Delete a dataset, snapshot, share or task. Data is lost", ["resource", "id"],
                     "destructive", resource=resource, id=item, options={"type": "object"}),
                spec("storage_disrupt", "Stop a service, or roll a dataset back to a snapshot (newer data is lost)",
                     ["action", "target"], "destructive", action={"enum": ["stop_service", "rollback_snapshot"]},
                     target=item, options={"type": "object"}),
            ]
        if self.nextcloud:
            out.append(spec("sync_health", "Nextcloud version, free space, user activity and background job age"))
        return out

    async def listing(self, resource, contains=None):
        rows = await self.truenas.call(RESOURCES[resource] + ".query")
        kept = [r for r in rows if not contains or contains in str(r.get("id", "")) or contains in str(r.get("name", ""))]
        # Raw rows can hold remote credentials and very large property sets.
        fields = ("id", "name", "pool", "type", "path", "enabled", "comment", "comments", "dataset", "source_datasets",
                  "target_dataset", "direction", "schedule", "recursive", "lifetime_value", "lifetime_unit", "ro")
        return {"total": len(kept), "items": [{k: r[k] for k in fields if k in r} for r in kept[:200]]}

    async def manage(self, name, args):
        if not self.everything:
            raise Refused("unknown tool")
        if name == "storage_list":
            return await self.listing(args["resource"], args.get("name_contains"))
        if name == "storage_create":
            return {"created": await self.truenas.call(RESOURCES[args["resource"]] + ".create", args["data"])}
        if name == "storage_update":
            return {"updated": await self.truenas.call(RESOURCES[args["resource"]] + ".update", args["id"], args["data"])}
        if name == "storage_delete":
            extra = [args["options"]] if args.get("options") else []
            await self.truenas.call(RESOURCES[args["resource"]] + ".delete", args["id"], *extra)
            return {"deleted": args["id"]}
        action, target = args["action"], args["target"]
        if (action in {"stop_service", "rollback_snapshot"}) != (name == "storage_disrupt"):
            raise Refused("use storage_disrupt for stopping and rolling back")
        if action == "rollback_snapshot":
            extra = [args["options"]] if args.get("options") else []
            return {"result": await self.truenas.call("pool.snapshot.rollback", target, *extra)}
        return {"action": action, "result": await self.truenas.call(ACTIONS[action], target)}

    async def run(self, name, args):
        if name.startswith("storage_") and name not in {"storage_alerts", "storage_jobs"}:
            return await self.manage(name, args)
        if name == "sync_health":
            data = (await self.nextcloud.get("/ocs/v2.php/apps/serverinfo/api/v1/info", format="json"))["ocs"]["data"]
            system = data.get("nextcloud", {}).get("system", {})
            return {"version": system.get("version"), "free_bytes": system.get("freespace"),
                    "files": data.get("nextcloud", {}).get("storage", {}).get("num_files"),
                    "active_users": data.get("activeUsers"), "database": data.get("server", {}).get("database", {}).get("type")}
        if name == "capacity":
            return [{"pool": p["name"], "status": p.get("status"), "healthy": p.get("healthy"), "size": p.get("size"),
                     "used": p.get("allocated"), "free": p.get("free"),
                     "percent_used": round(100 * p["allocated"] / p["size"], 1) if p.get("size") else None,
                     "scrub": (p.get("scan") or {}).get("state"), "scrub_errors": (p.get("scan") or {}).get("errors")}
                    for p in await self.truenas.call(METHODS["pools"])]
        if name == "disks":
            return [{k: d.get(k) for k in ("name", "model", "size", "type", "pool")}
                    for d in await self.truenas.call(METHODS["disks"])]
        if name == "storage_alerts":
            return [{"level": a.get("level"), "text": scrub(a.get("formatted"), 500), "since": when(a.get("datetime")),
                     "dismissed": a.get("dismissed")} for a in await self.truenas.call(METHODS["alerts"])]
        if name == "storage_jobs":
            jobs = await self.truenas.call(METHODS["jobs"])
            # Job arguments can hold credentials, so they are not returned.
            rows = [{"id": j.get("id"), "method": j.get("method"), "state": j.get("state"),
                     "error": scrub(j["error"], 300) if j.get("error") else None,
                     "finished": when(j.get("time_finished"))} for j in jobs[-100:]]
            # The system only shows a restricted credential its own jobs, so nothing is not the same as no failures.
            return {"jobs": rows, "note": None if rows else
                    "No jobs are visible to this credential. This does not show that none ran or failed; check alerts."}
        if name == "protection":
            out = []
            for kind in ("snapshot_tasks", "replication"):
                for task in await self.truenas.call(METHODS[kind]):
                    state = task.get("state") or {}
                    last = when(state.get("datetime"))
                    out.append({"kind": kind, "name": task.get("name") or task.get("dataset"), "enabled": task.get("enabled"),
                                "state": state.get("state"), "last_run": last,
                                "stale": bool(task.get("enabled")) and (last is None or self.clock() - last > STALE_SECONDS),
                                "failed": state.get("state") in {"ERROR", "FAILED"}})
            return out
        if name == "shares":
            out = []
            for kind in ("smb", "nfs"):
                for share in await self.truenas.call(METHODS[kind]):
                    label = share.get("name") or share.get("comment")
                    if label in self.shares:
                        out.append({"kind": kind, "share": label, "enabled": share.get("enabled"),
                                    "read_only": share.get("ro")})
            return out
        raise Refused("unknown tool")


def from_environment(env):
    truenas = None
    if env.get("TRUENAS_URL"):
        context = None
        if env["TRUENAS_URL"].startswith("wss://"):
            context = ssl.create_default_context(cafile=env.get("TRUENAS_CERT"))
            if env.get("TRUENAS_CERT"):
                context.check_hostname = False
                context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        truenas = TrueNas(env["TRUENAS_URL"], env["TRUENAS_API_KEY"], context)
    nextcloud = env.get("NEXTCLOUD_URL") and client(env["NEXTCLOUD_URL"], {"NC-Token": env["NEXTCLOUD_TOKEN"],
                                                                          "OCS-APIRequest": "true"})
    names = catalogue(env, "STORAGE_CATALOGUE")
    return Storage(truenas, nextcloud, names.get("shares", []), everything=names.get("everything", False))


if __name__ == "__main__":
    serve(from_environment(os.environ), 8015)
