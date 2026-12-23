"""Proxmox VE provider: statistics, guest power, snapshots and read-only guest-agent queries.

It has no operation that deletes, rolls back, creates or reconfigures a guest, and none that runs
a command inside one. Those requests are not in the code, whatever the API token would allow.

Settings: PROXMOX_URL, PROXMOX_TOKEN ("PVEAPIToken=user@realm!name=secret"), PROXMOX_CERT (the
server certificate to pin, PEM) and optionally MCP_PORT (default 8007). Listens on loopback only.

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


class Proxmox:
    def __init__(self, client):
        self.client = client

    async def request(self, method, path, **options):
        if method not in {"GET", "POST"}:
            raise ValueError("method not permitted")
        response = await self.client.request(method, "/api2/json" + path, **options)
        if response.status_code >= 400:
            detail = response.text[:600] if response.text else response.reason_phrase
            raise RuntimeError(f"Proxmox {response.status_code} {response.reason_phrase}: {detail}")
        return response.json().get("data")

    async def get(self, path, **params):
        return await self.request("GET", path, params={k: v for k, v in params.items() if v is not None})

    async def guest(self, vmid):
        """Where a guest lives: its API path and type."""
        for item in await self.get("/cluster/resources", type="vm"):
            if item.get("vmid") == vmid:
                return f"/nodes/{item['node']}/{item['type']}/{vmid}", item
        raise ValueError(f"no guest has VMID {vmid}")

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

        path, item = await self.guest(args["vmid"])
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
                raise ValueError("only virtual machines have a guest agent")
            return await self.get(f"{path}/agent/{args['query']}")
        if name == "container_interfaces":
            if item["type"] != "lxc":
                raise ValueError("not a container; use guest_agent with network-get-interfaces")
            return await self.get(path + "/interfaces")
        if name == "create_snapshot":
            task = await self.request("POST", path + "/snapshot", data={
                "snapname": args["name"], "description": args.get("description", "")})
        elif name in {"start_guest", "interrupt_guest"}:
            task = await self.request("POST", f"{path}/status/{args['action']}")
        else:
            raise ValueError("unknown tool")
        return {"task": task, "node": item["node"], "guest": item.get("name"), "vmid": args["vmid"],
                "note": "Accepted, not finished. Check task_status, then guest_status, before reporting success."}


def make_app(proxmox):
    server = Server("proxmox-provider")

    @server.list_tools()
    async def list_tools():
        return TOOLS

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
    uvicorn.run(make_app(Proxmox(client_from_environment(os.environ))), host="127.0.0.1",
                port=int(os.environ.get("MCP_PORT", "8007")), access_log=False)
