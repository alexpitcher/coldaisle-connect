"""Proxmox VE provider: statistics, guest power, snapshots and read-only guest-agent queries.

It has no operation that deletes, rolls back or overwrites a guest, and none that runs a command
inside one. The only guest it creates is a restore into a number from PROXMOX_RESTORE_VMIDS that
is not in use, and the only setting it changes is unplugging that restored guest's network.

PROXMOX_EVERYTHING=true additionally allows changing a guest's size and labels, growing a disk and
cloning a guest. There is still nothing that deletes, rolls back or runs a command inside a guest, and
protected guests are still left alone.

Settings: PROXMOX_URL, PROXMOX_TOKEN ("PVEAPIToken=user@realm!name=secret"), PROXMOX_CERT (the
server certificate to pin, PEM) and optionally PROXMOX_RESTORE_VMIDS ("9000-9099"), PROXMOX_PROTECTED_VMIDS
(comma separated, never powered or snapshotted) and MCP_PORT (default 8007). Listens on loopback only.

Run:  python -m coldaisle_connect.proxmox
"""
import os
import re
import ssl
from contextlib import asynccontextmanager
from urllib.parse import quote

import httpx
import uvicorn
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.routing import Route
from .refused import Refused

TEXT = {"type": "string", "pattern": "^[A-Za-z0-9._-]{1,63}$"}
VMID = {"type": "integer", "minimum": 100, "maximum": 999999999}
TIMEFRAME = {"enum": ["hour", "day", "week", "month", "year"]}
UPID = {"type": "string", "pattern": "^UPID:[A-Za-z0-9._@!:-]{10,200}$"}
AGENT_QUERIES = ["info", "get-osinfo", "get-host-name", "get-time", "get-timezone", "get-users", "get-vcpus",
                 "get-fsinfo", "get-memory-block-info", "network-get-interfaces"]
TOP_METRICS = ["cpu", "mem", "disk", "netin", "netout", "diskread", "diskwrite", "uptime"]


def spec(tool_name, summary, required=(), risk="read", **properties):
    return types.Tool(
        name=tool_name, description=summary,
        inputSchema={"type": "object", "properties": properties, "required": list(required), "additionalProperties": False},
        annotations=types.ToolAnnotations(readOnlyHint=risk == "read", destructiveHint=risk == "destructive"))


TOOLS = [
    spec("cluster_status", "Cluster and node membership, quorum and online state"),
    spec("list_resources", "Every node, VM, container and storage with current CPU, memory, disk, network and uptime",
         type={"enum": ["vm", "node", "storage", "sdn"]}),
    spec("top_guests", "Guests ranked by one current metric", ["metric"], metric={"enum": TOP_METRICS},
         limit={"type": "integer", "minimum": 1, "maximum": 100}),
    spec("node_status", "Node CPU, load, memory, swap, root disk, kernel and uptime", ["node"], node=TEXT),
    spec("node_history", "Node CPU, IO wait, load, memory, disk and network over time", ["node", "timeframe"],
         node=TEXT, timeframe=TIMEFRAME),
    spec("node_disks", "Physical disks with health and wearout", ["node"], node=TEXT),
    spec("node_network", "Node network interfaces and bridges", ["node"], node=TEXT),
    spec("node_services", "Node system services and their state", ["node"], node=TEXT),
    spec("node_updates", "Package updates waiting on a node", ["node"], node=TEXT),
    spec("node_tasks", "Recent tasks, including failed ones", ["node"], node=TEXT,
         limit={"type": "integer", "minimum": 1, "maximum": 200}, errors_only={"type": "boolean"}),
    spec("task_status", "Whether one task is running, and its exit status", ["node", "upid"], node=TEXT, upid=UPID),
    spec("task_log", "Log lines of one task", ["node", "upid"], node=TEXT, upid=UPID),
    spec("storage_status", "Capacity and state of each storage on a node", ["node"], node=TEXT),
    spec("storage_history", "Storage usage over time", ["node", "storage", "timeframe"],
         node=TEXT, storage=TEXT, timeframe=TIMEFRAME),
    spec("storage_content", "Volumes on a storage, including backups and disk images", ["node", "storage"],
         node=TEXT, storage=TEXT),
    spec("backup_jobs", "Scheduled backup jobs"),
    spec("guests_without_backup", "Guests that no backup job covers"),
    spec("guest_status", "Live status and resource use of one VM or container", ["vmid"], vmid=VMID),
    spec("guest_history", "One guest's CPU, memory, disk and network over time", ["vmid", "timeframe"],
         vmid=VMID, timeframe=TIMEFRAME),
    spec("guest_config", "Configuration of one VM or container", ["vmid"], vmid=VMID),
    spec("list_snapshots", "Snapshots of one guest", ["vmid"], vmid=VMID),
    spec("guest_agent", "Ask the QEMU guest agent one read-only question: OS, filesystems, addresses, users and so on",
         ["vmid", "query"], vmid=VMID, query={"enum": AGENT_QUERIES}),
    spec("container_interfaces", "Network addresses of one container", ["vmid"], vmid=VMID),
    spec("start_guest", "Start or resume a stopped or suspended guest", ["vmid", "action"], "write",
         vmid=VMID, action={"enum": ["start", "resume"]}),
    spec("create_snapshot", "Take a snapshot of a guest", ["vmid", "name"], "write", vmid=VMID,
         name={"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{1,39}$"},
         description={"type": "string", "maxLength": 200}),
    spec("interrupt_guest", "Shut down, reboot, suspend or hard stop a guest. This interrupts whatever it runs",
         ["vmid", "action"], "destructive", vmid=VMID, action={"enum": ["shutdown", "reboot", "suspend", "stop"]}),
]


BACKUP_TOOLS = [
    spec("run_backup", "Back up one guest now to a backup storage", ["vmid", "storage"], "write", vmid=VMID, storage=TEXT),
    spec("restore_backup", "Restore a backup as a new, powered-off guest in the rehearsal number range. Never in place",
         ["node", "volid", "vmid", "storage"], "destructive", node=TEXT, vmid=VMID, storage=TEXT,
         volid={"type": "string", "pattern": "^[A-Za-z0-9_-]+:backup/[A-Za-z0-9._:/-]+$"}),
    spec("isolate_restore", "Unplug the network of a restored guest before it is ever started", ["vmid"], "write", vmid=VMID),
]


# Settings that change size or labels only. Raw arguments, hooks, devices and passthrough stay out.
SETTINGS = {"cores": {"type": "integer", "minimum": 1, "maximum": 256},
            "sockets": {"type": "integer", "minimum": 1, "maximum": 8},
            "memory": {"type": "integer", "minimum": 64}, "balloon": {"type": "integer", "minimum": 0},
            "swap": {"type": "integer", "minimum": 0}, "name": TEXT, "hostname": TEXT, "onboot": {"type": "boolean"},
            "description": {"type": "string", "maxLength": 8000}, "tags": {"type": "string", "maxLength": 500}}
OPEN_TOOLS = [
    spec("update_guest", "Change a guest's cores, memory, name, tags, description or start at boot. Some take effect "
         "at the next restart", ["vmid", "settings"], "write", vmid=VMID,
         settings={"type": "object", "properties": SETTINGS, "additionalProperties": False, "minProperties": 1}),
    spec("grow_disk", "Make a guest disk larger. It cannot be shrunk again", ["vmid", "disk", "add_gb"], "write",
         vmid=VMID, disk={"type": "string", "pattern": r"^(scsi|virtio|sata|ide|mp|rootfs)\d{0,2}$"},
         add_gb={"type": "integer", "minimum": 1, "maximum": 2000}),
    spec("clone_guest", "Make a full, powered-off copy of a guest under an unused number", ["vmid", "new_vmid", "name"],
         "write", vmid=VMID, new_vmid=VMID, name=TEXT),
]


class Proxmox:
    def __init__(self, client, restore_range=None, protected=(), everything=False):
        self.client, self.everything = client, bool(everything)
        self.restore_range, self.protected = restore_range, set(protected)

    def tools(self):
        return TOOLS + (BACKUP_TOOLS if self.restore_range else BACKUP_TOOLS[:1]) + (OPEN_TOOLS if self.everything else [])

    async def request(self, method, path, **options):
        changeable = self.everything and re.fullmatch(r"/nodes/[^/]+/(?:qemu|lxc)/\d+/(?:config|resize)", path)
        if method not in {"GET", "POST"} and not (method == "PUT" and (self.rehearsal(path) or changeable)):
            raise ValueError("method not permitted")
        response = await self.client.request(method, "/api2/json" + path, **options)
        if response.status_code >= 400:
            detail = response.text[:600] if response.text else response.reason_phrase
            raise RuntimeError(f"Proxmox {response.status_code} {response.reason_phrase}: {detail}")
        return response.json().get("data")

    def rehearsal(self, path):
        found = re.fullmatch(r"/nodes/[^/]+/(?:qemu|lxc)/(\d+)/config", path)
        return bool(found and self.restore_range and int(found[1]) in self.restore_range)

    async def linked(self, path):
        """Network devices of a guest that are still plugged in."""
        config = await self.get(path + "/config")
        return {k: v for k, v in config.items() if re.fullmatch(r"net\d+", k) and "link_down=1" not in v}

    async def get(self, path, **params):
        return await self.request("GET", path, params={k: v for k, v in params.items() if v is not None})

    async def guest(self, vmid):
        """Where a guest lives: its API path and type."""
        for item in await self.get("/cluster/resources", type="vm"):
            if item.get("vmid") == vmid:
                return f"/nodes/{item['node']}/{item['type']}/{vmid}", item
        raise Refused(f"no guest has VMID {vmid}")

    async def change(self, name, args, path, item):
        if not self.everything:
            raise Refused("unknown tool")
        if name != "clone_guest" and args["vmid"] in self.protected:
            raise Refused("that guest is protected and is not changed from here")
        if name == "clone_guest":
            new = args["new_vmid"]
            if new in self.protected or any(g.get("vmid") == new for g in await self.get("/cluster/resources", type="vm")):
                raise Refused("that number is in use; nothing is overwritten")
            key = "hostname" if item["type"] == "lxc" else "name"
            task = await self.request("POST", path + "/clone", data={"newid": new, key: args["name"], "full": 1})
            return {"task": task, "node": item["node"], "vmid": new,
                    "note": "Accepted, not finished. It keeps the source's addresses: check them before starting it."}
        if name == "grow_disk":
            task = await self.request("PUT", path + "/resize", data={"disk": args["disk"], "size": f"+{args['add_gb']}G"})
            return {"task": task, "node": item["node"], "vmid": args["vmid"], "disk": args["disk"]}
        settings = {k: int(v) if isinstance(v, bool) else v for k, v in args["settings"].items()}
        if not settings or set(settings) - set(SETTINGS):
            raise Refused("only size and label settings are changed here")
        before = await self.get(path + "/config")
        await self.request("PUT", path + "/config", data=settings)
        after = await self.get(path + "/config")
        return {"vmid": args["vmid"], "before": {k: before.get(k) for k in settings},
                "after": {k: after.get(k) for k in settings},
                "verified": all(str(after.get(k)) == str(v) for k, v in settings.items())}

    async def run(self, name, args):
        node = f"/nodes/{args.get('node')}"
        if name == "cluster_status":
            return await self.get("/cluster/status")
        if name == "list_resources":
            return await self.get("/cluster/resources", type=args.get("type"))
        if name == "top_guests":
            guests = [g for g in await self.get("/cluster/resources", type="vm") if not g.get("template")]
            ranked = sorted(guests, key=lambda g: g.get(args["metric"]) or 0, reverse=True)
            return ranked[:args.get("limit", 10)]
        simple = {"node_status": "/status", "node_network": "/network", "node_services": "/services",
                  "node_disks": "/disks/list", "node_updates": "/apt/update", "storage_status": "/storage"}
        if name in simple:
            return await self.get(node + simple[name])
        if name == "node_history":
            return await self.get(node + "/rrddata", timeframe=args["timeframe"])
        if name == "node_tasks":
            return await self.get(node + "/tasks", limit=args.get("limit", 50),
                                  errors=1 if args.get("errors_only") else None)
        if name in {"task_status", "task_log"}:
            return await self.get(f"{node}/tasks/{quote(args['upid'], safe='')}/{name.removeprefix('task_')}")
        if name == "storage_history":
            return await self.get(f"{node}/storage/{args['storage']}/rrddata", timeframe=args["timeframe"])
        if name == "storage_content":
            return await self.get(f"{node}/storage/{args['storage']}/content")
        if name == "backup_jobs":
            return await self.get("/cluster/backup")
        if name == "guests_without_backup":
            return await self.get("/cluster/backup-info/not-backed-up")

        if name == "restore_backup":
            vmid, volid = args["vmid"], args["volid"]
            if not self.restore_range or vmid not in self.restore_range:
                raise Refused("restores go only into the rehearsal number range")
            if any(g.get("vmid") == vmid for g in await self.get("/cluster/resources", type="vm")):
                raise Refused("that number is in use; nothing is overwritten")
            container = "/ct/" in volid or "vzdump-lxc-" in volid
            data = {"vmid": vmid, "storage": args["storage"], "start": 0, "unique": 1}
            data.update({"ostemplate": volid, "restore": 1} if container else {"archive": volid})
            task = await self.request("POST", f"{node}/{'lxc' if container else 'qemu'}", data=data)
            return {"task": task, "node": args["node"], "vmid": vmid,
                    "note": "Accepted. When task_status succeeds, call isolate_restore before starting it."}

        path, item = await self.guest(args["vmid"])
        if name in {"start_guest", "interrupt_guest", "create_snapshot"} and args["vmid"] in self.protected:
            raise Refused("that guest is protected and is not changed from here")
        if name in {"update_guest", "grow_disk", "clone_guest"}:
            return await self.change(name, args, path, item)
        if name == "start_guest" and self.restore_range and args["vmid"] in self.restore_range:
            if await self.linked(path):
                raise Refused("a restored guest must have its network unplugged before it starts")
        if name == "isolate_restore":
            if args["vmid"] not in (self.restore_range or ()):
                raise Refused("only restored rehearsal guests are changed")
            plugged = await self.linked(path)
            if plugged:
                await self.request("PUT", path + "/config", data={k: v + ",link_down=1" for k, v in plugged.items()})
            return {"vmid": args["vmid"], "unplugged": sorted(plugged), "isolated": not await self.linked(path)}
        if name == "run_backup":
            task = await self.request("POST", f"/nodes/{item['node']}/vzdump", data={
                "vmid": args["vmid"], "storage": args["storage"], "mode": "snapshot"})
            return {"task": task, "node": item["node"], "vmid": args["vmid"],
                    "note": "Accepted, not finished. Check task_status, then storage_content, before reporting success."}
        if name == "guest_status":
            return await self.get(path + "/status/current")
        if name == "guest_history":
            return await self.get(path + "/rrddata", timeframe=args["timeframe"])
        if name == "guest_config":
            return await self.get(path + "/config")
        if name == "list_snapshots":
            return await self.get(path + "/snapshot")
        if name == "guest_agent":
            if item["type"] != "qemu":
                raise Refused("only virtual machines have a guest agent")
            return await self.get(f"{path}/agent/{args['query']}")
        if name == "container_interfaces":
            if item["type"] != "lxc":
                raise Refused("not a container; use guest_agent with network-get-interfaces")
            return await self.get(path + "/interfaces")
        if name == "create_snapshot":
            task = await self.request("POST", path + "/snapshot", data={
                "snapname": args["name"], "description": args.get("description", "")})
        elif name in {"start_guest", "interrupt_guest"}:
            task = await self.request("POST", f"{path}/status/{args['action']}")
        else:
            raise Refused("unknown tool")
        return {"task": task, "node": item["node"], "guest": item.get("name"), "vmid": args["vmid"],
                "note": "Accepted, not finished. Check task_status, then guest_status, before reporting success."}


def make_app(proxmox):
    server = Server("proxmox-provider")

    @server.list_tools()
    async def list_tools():
        return proxmox.tools()

    @server.call_tool()
    async def call(name, args):
        return {"data": await proxmox.run(name, args)}

    manager = StreamableHTTPSessionManager(server, stateless=True, json_response=True)

    class Endpoint:
        async def __call__(self, scope, receive, send):
            await manager.handle_request(scope, receive, send)

    @asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    return Starlette(routes=[Route("/mcp", endpoint=Endpoint())], lifespan=lifespan)


def client_from_environment(env):
    url, token, cert = env["PROXMOX_URL"], env["PROXMOX_TOKEN"], env["PROXMOX_CERT"]
    if not url.startswith("https://") or not re.fullmatch(r"PVEAPIToken=[^\s=]+![^\s=]+=[0-9a-fA-F-]{36}", token):
        raise SystemExit("PROXMOX_URL must be https and PROXMOX_TOKEN a PVEAPIToken header value")
    # Trust exactly the pinned certificate. Its names need not match the address used to reach it.
    context = ssl.create_default_context(cafile=cert)
    context.check_hostname = False
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    return httpx.AsyncClient(base_url=url.rstrip("/"), headers={"Authorization": token}, verify=context,
                             timeout=20, follow_redirects=False, trust_env=False)


if __name__ == "__main__":
    low, _, high = os.environ.get("PROXMOX_RESTORE_VMIDS", "").partition("-")
    protected = [int(v) for v in os.environ.get("PROXMOX_PROTECTED_VMIDS", "").split(",") if v]
    uvicorn.run(make_app(Proxmox(client_from_environment(os.environ), range(int(low), int(high) + 1) if high else None,
                                 protected, os.environ.get("PROXMOX_EVERYTHING") == "true")), host="127.0.0.1",
                port=int(os.environ.get("MCP_PORT", "8007")), access_log=False)
