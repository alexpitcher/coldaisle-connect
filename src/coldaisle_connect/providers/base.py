"""What every provider shares: tool shapes, a bounded HTTP client, secret scrubbing and serving."""
import json
import os
import re
from contextlib import asynccontextmanager

import httpx
import uvicorn
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.routing import Route

from ..refused import Refused

NAME = {"type": "string", "pattern": "^[A-Za-z0-9._:-]{1,128}$"}
SECRETS = re.compile(
    r"(?i)(authorization:\s*\S+\s+\S+|bearer\s+[A-Za-z0-9._~+/=-]{12,}|(?:password|passwd|secret|token|api[_-]?key)"
    r"[\"']?\s*[=:]\s*[\"']?[^\s\"',;]+|gh[pousr]_[A-Za-z0-9]{20,}|tskey-[A-Za-z0-9-]+|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----)", re.S)


def scrub(text, limit=20000):
    """Log text with credentials removed, keeping the newest part."""
    return SECRETS.sub("[REDACTED]", str(text))[-limit:]


def spec(tool_name, summary, required=(), risk="read", **properties):
    return types.Tool(
        name=tool_name, description=summary,
        inputSchema={"type": "object", "properties": properties, "required": list(required), "additionalProperties": False},
        annotations=types.ToolAnnotations(readOnlyHint=risk == "read", destructiveHint=risk == "destructive"))


def catalogue(env, key):
    """The operator's JSON file naming what may be acted on."""
    path = env.get(key)
    if not path:
        return {}
    with open(path) as handle:
        return json.load(handle)


class Api:
    """One upstream HTTP API with a fixed set of methods and readable errors."""

    def __init__(self, client, label, methods=("GET",)):
        self.client, self.label, self.methods = client, label, set(methods)

    async def request(self, method, path, raw=False, **options):
        if method not in self.methods:
            raise ValueError("method not permitted")
        response = await self.client.request(method, path, **options)
        if 400 <= response.status_code < 500 and response.status_code != 408 and method != "GET":
            # The upstream rejected the request, so nothing was changed. Its reason tells the caller what to fix.
            raise Refused(f"{self.label} {response.status_code} {response.reason_phrase}: {scrub(response.text, 600)}")
        if response.status_code >= 400:
            raise RuntimeError(f"{self.label} {response.status_code} {response.reason_phrase}: {scrub(response.text, 600)}")
        if raw:
            return response
        return response.json() if response.content else {}

    async def get(self, path, **params):
        return await self.request("GET", path, params={k: v for k, v in params.items() if v is not None})


def client(url, headers=None, auth=None, verify=True, transport=None):
    if not url.startswith(("https://", "http://")):
        raise SystemExit("upstream URL must be http or https")
    return httpx.AsyncClient(base_url=url.rstrip("/"), headers=headers or {}, auth=auth, verify=verify,
                             transport=transport, timeout=20, follow_redirects=False, trust_env=False)


def make_app(name, tools, run):
    server = Server(name)

    @server.list_tools()
    async def list_tools():
        return tools

    @server.call_tool()
    async def call(tool, args):
        return {"data": await run(tool, args)}

    manager = StreamableHTTPSessionManager(server, stateless=True, json_response=True)

    class Endpoint:
        async def __call__(self, scope, receive, send):
            await manager.handle_request(scope, receive, send)

    @asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    return Starlette(routes=[Route("/mcp", endpoint=Endpoint())], lifespan=lifespan)


def serve(provider, default_port):
    """Listen on loopback only; the gateway is the only intended caller."""
    uvicorn.run(make_app(type(provider).__name__.lower() + "-provider", provider.tools(), provider.run),
                host="127.0.0.1", port=int(os.environ.get("MCP_PORT", default_port)), access_log=False)
