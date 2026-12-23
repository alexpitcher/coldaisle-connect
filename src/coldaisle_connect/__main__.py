"""HTTP MCP service, using the official MCP SDK's transport and auth middleware."""
import argparse
import asyncio
import logging
from urllib.parse import urlsplit
from contextlib import asynccontextmanager

import uvicorn
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend, RequireAuthMiddleware
from mcp.server.auth.middleware.auth_context import AuthContextMiddleware, get_access_token
from mcp.server.auth.routes import create_protected_resource_routes, build_resource_metadata_url
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.routing import Route

from .auth import Verifier
from .config import load
from .gateway import Gateway, failure


def make_app(config=None, connector=None, verifier=None):
    server = Server("coldaisle-connect", instructions="Use only the explicitly exposed tools; verify live state after changes.")
    gateway = Gateway(config, connector) if connector else Gateway(config) if config else None

    @server.list_tools()
    async def tools():
        if not gateway:
            return [types.Tool(name="ping", description="Harmless local connectivity test",
                               inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
                               annotations=types.ToolAnnotations(readOnlyHint=True))]
        token = get_access_token()
        return await gateway.list_tools(token.scopes, token.subject) if token else []

    @server.call_tool(validate_input=False)
    async def call(name, args):
        if not gateway:
            return {"status": "ok", "mode": "demo"} if name == "ping" and not args else failure("Unknown tool.")
        token = get_access_token()
        return await gateway.call(name, args, token.scopes, token.subject) if token else failure("Authentication required.")

    # OAuth protects production requests; the local demo never exposes infrastructure.
    # Only the configured external resource origin and loopback may address this service.
    hosts = ["127.0.0.1", "127.0.0.1:*", "localhost", "localhost:*"]
    origins = ["http://127.0.0.1:*", "http://localhost:*"]
    if config:
        resource_host = urlsplit(config.auth.resource_url)
        hosts.append(resource_host.netloc)
        origins.append(f"{resource_host.scheme}://{resource_host.netloc}")
    security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=hosts, allowed_origins=origins)
    manager = StreamableHTTPSessionManager(server, stateless=True, json_response=True, security_settings=security)

    class Endpoint:
        async def __call__(self, scope, receive, send):
            await manager.handle_request(scope, receive, send)

    endpoint = Endpoint()
    middleware = []
    routes = []
    if config:
        auth = config.auth
        resource = AnyHttpUrl(auth.resource_url)
        endpoint = RequireAuthMiddleware(endpoint, [auth.read_scope], build_resource_metadata_url(resource))
        middleware = [Middleware(AuthenticationMiddleware, backend=BearerAuthBackend(verifier or Verifier(auth))),
                      Middleware(AuthContextMiddleware)]
        routes.extend(create_protected_resource_routes(resource, [AnyHttpUrl(auth.issuer)],
            scopes_supported=[auth.read_scope, auth.write_scope, auth.destructive_scope]))
    routes.append(Route("/mcp", endpoint=endpoint))

    @asynccontextmanager
    async def lifespan(app):
        timer = asyncio.create_task(gateway.scheduler()) if gateway else None
        try:
            async with manager.run():
                yield
        finally:
            if timer:
                timer.cancel()
            if gateway:
                await gateway.shutdown()

    return Starlette(routes=routes, middleware=middleware, lifespan=lifespan)


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--config")
    group.add_argument("--demo", action="store_true")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING)
    logging.getLogger("coldaisle.audit").setLevel(logging.INFO)
    config = load(args.config) if args.config else None
    uvicorn.run(make_app(config), host="127.0.0.1", port=args.port, access_log=False)


if __name__ == "__main__":
    main()
