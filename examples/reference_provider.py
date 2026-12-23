"""A synthetic provider showing what Connect needs for safe changes. No real equipment.

Run:  python examples/reference_provider.py   (listens on http://127.0.0.1:8900/mcp)

A provider gets current-state diffs, readback and undo when it has a read tool that
returns the fields its write tool sets, marks reads with readOnlyHint, and uses a
closed input schema.
"""
from contextlib import asynccontextmanager

import uvicorn
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.routing import Route

WIDGETS = {"w1": {"name": "first", "enabled": True, "mac": "02:00:00:00:00:01", "ip": "192.0.2.10"}}
TEXT = {"type": "string"}


def closed(properties, required):
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


TOOLS = [
    types.Tool(name="list_widgets", description="List widgets", inputSchema=closed({}, []),
               annotations=types.ToolAnnotations(readOnlyHint=True)),
    types.Tool(name="get_widget", description="Read one widget", inputSchema=closed({"id": TEXT}, ["id"]),
               annotations=types.ToolAnnotations(readOnlyHint=True)),
    types.Tool(name="set_widget", description="Rename, enable or disable a widget",
               inputSchema=closed({"id": TEXT, "name": TEXT, "enabled": {"type": "boolean"}}, ["id"]),
               annotations=types.ToolAnnotations(readOnlyHint=False)),
    types.Tool(name="create_widget", description="Create a disabled widget", inputSchema=closed({"id": TEXT, "name": TEXT}, ["id", "name"]),
               annotations=types.ToolAnnotations(readOnlyHint=False, destructiveHint=False)),
    types.Tool(name="delete_widget", description="Delete a widget", inputSchema=closed({"id": TEXT}, ["id"]),
               annotations=types.ToolAnnotations(readOnlyHint=False, destructiveHint=True)),
]


def make_app(widgets=None):
    state = {k: dict(v) for k, v in (widgets or WIDGETS).items()}
    server = Server("reference-provider")

    @server.list_tools()
    async def list_tools():
        return TOOLS

    @server.call_tool()
    async def call(name, args):
        if name == "list_widgets":
            return {"widgets": [{"id": k, **v} for k, v in state.items()]}
        if name == "create_widget":
            if args["id"] in state:
                raise ValueError("that widget already exists")
            state[args["id"]] = {"name": args["name"], "enabled": False}
        if name == "delete_widget":
            del state[args["id"]]
            return {"deleted": args["id"]}
        widget = state[args["id"]]
        if name == "set_widget":
            widget.update({k: v for k, v in args.items() if k != "id"})
        return {"widget": {"id": args["id"], **widget}}

    manager = StreamableHTTPSessionManager(server, stateless=True, json_response=True)

    class Endpoint:
        async def __call__(self, scope, receive, send):
            await manager.handle_request(scope, receive, send)

    @asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    return Starlette(routes=[Route("/mcp", endpoint=Endpoint())], lifespan=lifespan)


if __name__ == "__main__":
    uvicorn.run(make_app(), host="127.0.0.1", port=8900)
