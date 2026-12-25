"""Human-operated CLI, using exactly the same MCP policy as cloud clients."""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from . import local
from .config import Backend, load
from .conformance import review
from .gateway import all_tools, upstream
from .policy import fingerprint
from .profiles import propose


def print_json(value):
    print(json.dumps(value, indent=2, ensure_ascii=False))


def arguments(path):
    if not path:
        return {}
    data = json.load(sys.stdin) if path == "-" else json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise ValueError("arguments must be a JSON object")
    return data


async def inspect_backend(backend):
    async with asyncio.timeout(30):
        async with upstream(backend,30) as session:
            tools = await all_tools(session)
    return [{"name":t.name,"schema_sha256":fingerprint(t),"inputSchema":t.inputSchema,
             "outputSchema":t.outputSchema,"annotations":t.annotations.model_dump(mode="json") if t.annotations else None}
            for t in tools]


async def doctor(config):
    reports = []
    for backend in config.backends:
        try:
            async with asyncio.timeout(30):
                async with upstream(backend,30) as session:
                    report = review(backend, await all_tools(session))
            report["status"] = "review" if report["failures"] else "ok"
            reports.append(report)
        except Exception:
            reports.append({"backend":backend.namespace,"status":"unreachable"})
    return {"writes_enabled":config.writes_enabled,"destructive_enabled":config.destructive_enabled,"backends":reports}


async def smoke(url, token):
    """Read-only checks of a deployed gateway: anonymous refusal, discovery and capability report."""
    endpoint = Backend(namespace="gateway",url=url,tools={})
    checks = []
    def record(name, passed, detail=None):
        checks.append({"check":name,"passed":bool(passed),**({"detail":detail} if detail is not None else {})})
    async with httpx.AsyncClient(trust_env=False,follow_redirects=False,timeout=30) as anonymous:
        response = await anonymous.post(endpoint.url,json={"jsonrpc":"2.0","id":1,"method":"tools/list"},
                                        headers={"Accept":"application/json, text/event-stream"})
        record("anonymous_request_refused", response.status_code == 401, response.status_code)
    if token:
        async with httpx.AsyncClient(headers={"Authorization":f"Bearer {token}"},trust_env=False,
                                     follow_redirects=False,timeout=95) as http:
            async with streamable_http_client(endpoint.url,http_client=http) as (r,w,_):
                async with ClientSession(r,w) as session:
                    await session.initialize()
                    names = [t.name for t in await all_tools(session)]
                    record("tools_discovered", any(not n.startswith("connect__") for n in names), len(names))
                    result = await session.call_tool("connect__capabilities",{})
                    rows = (result.structuredContent or {}).get("tools",[])
                    broken = [row["tool"] for row in rows if row.get("reason") in
                              {"provider_unreachable","not_advertised","contract_changed_since_review"}]
                    record("configured_tools_usable", rows and not broken, broken)
    return {"passed":all(c["passed"] for c in checks),"authenticated":bool(token),"checks":checks}


async def client_command(ns):
    # Reuse Backend URL validation, but send only the explicitly supplied access token.
    endpoint = Backend(namespace="gateway",url=ns.url,tools={})
    token = os.environ.get(ns.token_env)
    if not token:
        raise ValueError("access token environment variable is missing")
    async with httpx.AsyncClient(headers={"Authorization":f"Bearer {token}"},trust_env=False,
                                 follow_redirects=False,timeout=95) as http:
        async with streamable_http_client(endpoint.url,http_client=http) as (r,w,_):
            async with ClientSession(r,w) as session:
                await session.initialize()
                if ns.action == "list":
                    print_json([t.model_dump(mode="json",exclude_none=True) for t in await all_tools(session)])
                    return 0
                if ns.action == "call":
                    result = await session.call_tool(ns.tool,arguments(ns.arguments))
                elif ns.action == "plan":
                    result = await session.call_tool("connect__plan",{"tool":ns.tool,"arguments":arguments(ns.arguments)})
                elif ns.action == "apply":
                    if not ns.yes:
                        raise ValueError("review plan first, then use --yes explicitly")
                    result = await session.call_tool("connect__apply",{"operation_id":ns.operation_id,"tool":ns.tool,
                        "arguments":arguments(ns.arguments),"background":ns.background})
                elif ns.action == "status":
                    result = await session.call_tool("connect__operation_status",{"operation_id":ns.operation_id})
                else:
                    result = await session.call_tool("connect__operations",{})
                print_json(result.model_dump(mode="json",exclude_none=True))
                return 1 if result.isError else 0


def main():
    p = argparse.ArgumentParser(description="ColdAisle Connect operator tools")
    commands = p.add_subparsers(dest="action", required=True)
    i = commands.add_parser("inspect",help="Inspect a configured upstream, without invoking tools")
    i.add_argument("--config",required=True); i.add_argument("--backend",required=True)
    profile = commands.add_parser("profile",help="Generate candidate policies from observed provider tools; does not enable them")
    profile.add_argument("--config",required=True); profile.add_argument("--backend",required=True)
    profile.add_argument("--provider",choices=["mist","unifi","unifi-key","generic"],required=True)
    profile.add_argument("--read",action="append",default=[],help="Generic provider: read-only tool to admit (repeatable)")
    profile.add_argument("--everything",action="store_true",help="Admit every operation on any object; deletes still need a confirmed plan")
    profile.add_argument("--org"); profile.add_argument("--site"); profile.add_argument("--target")
    profile.add_argument("--port",type=int,action="append",default=[],help="Approved spare switch port (repeatable)")
    for flag, text in (("--wlan", "Approved WLAN ID"), ("--client", "Approved client MAC"),
                       ("--port-profile", "Switch port profile ID that may be assigned"),
                       ("--network", "Network ID a new WLAN may use")):
        profile.add_argument(flag, action="append", default=[], help=f"{text} (repeatable)")
    d = commands.add_parser("doctor",help="Validate configuration and compare upstream tool contracts")
    d.add_argument("--config",required=True)
    con = commands.add_parser("console",help="Browser console on loopback, for a person on the gateway host")
    con.add_argument("--config",required=True); con.add_argument("--port",type=int,default=8770)
    sm = commands.add_parser("smoke",help="Read-only checks of a running gateway")
    sm.add_argument("--url",default="http://127.0.0.1:8765/mcp")
    sm.add_argument("--token-env",default="CONNECT_ACCESS_TOKEN")
    lc = commands.add_parser("local",help="Use the gateway host's own config and credentials; no token needed")
    lc.add_argument("--config",required=True)
    lc.add_argument("local_action",choices=["list","call","history","approvals","approve","reject"])
    lc.add_argument("tool",nargs="?"); lc.add_argument("--arguments",help="JSON file or '-' for stdin")
    lc.add_argument("--yes",action="store_true",help="Required for tools that change equipment")
    for action in ("list","call","plan","apply","status","operations"):
        c = commands.add_parser(action)
        c.add_argument("--url",default="http://127.0.0.1:8765/mcp")
        c.add_argument("--token-env",default="CONNECT_ACCESS_TOKEN")
        if action in {"call","plan","apply"}:
            c.add_argument("tool"); c.add_argument("--arguments",help="JSON file or '-' for stdin")
        if action in {"apply","status"}:
            c.add_argument("operation_id")
        if action == "apply":
            c.add_argument("--yes",action="store_true"); c.add_argument("--background",action="store_true")
    ns = p.parse_args()
    try:
        if ns.action in {"inspect","profile"}:
            config = load(ns.config)
            backend = next(b for b in config.backends if b.namespace == ns.backend)
            observed = asyncio.run(inspect_backend(backend))
            print_json(propose(ns.provider,observed,ns.org,ns.target,ns.site,ns.port,ns.wlan,ns.client,ns.port_profile,ns.read,ns.network,ns.everything) if ns.action=="profile" else observed)
            return 0
        if ns.action == "console":
            from . import console
            console.run(ns.config, ns.port)
            return 0
        if ns.action == "smoke":
            data = asyncio.run(smoke(ns.url, os.environ.get(ns.token_env)))
            print_json(data)
            return int(not data["passed"])
        if ns.action == "local":
            if ns.local_action == "history":
                print_json(local.history(ns.config))
                return 0
            if ns.local_action in {"approvals", "approve", "reject"}:
                if ns.local_action != "approvals" and not ns.tool:
                    raise ValueError("name the operation")
                data, code = asyncio.run(local.approvals(ns.config, ns.local_action, ns.tool))
                print_json(data)
                return code
            if ns.local_action == "list":
                print_json(asyncio.run(local.list_tools(ns.config)))
                return 0
            if not ns.tool:
                raise ValueError("name a tool")
            data, code = asyncio.run(local.call(ns.config, ns.tool, arguments(ns.arguments), ns.yes))
            print_json(data)
            return code
        if ns.action == "doctor":
            data = asyncio.run(doctor(load(ns.config)))
            print_json(data)
            return int(any(b["status"]!="ok" for b in data["backends"]))
        return asyncio.run(client_command(ns))
    except Exception:
        print("Operation failed; check local configuration, authorization and reachability. Do not blindly retry writes.",file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
