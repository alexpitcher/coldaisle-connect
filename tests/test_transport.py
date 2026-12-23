"""Loopback-only real upstream MCP transport; no vendor or external network calls."""
import asyncio
import os
import socket
import unittest
from unittest.mock import patch

import uvicorn
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.responses import Response
from contextlib import asynccontextmanager

from coldaisle_connect.gateway import Gateway
from coldaisle_connect.policy import fingerprint
from test_gateway import configuration, tool


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_http_upstream_token_and_write(self):
        server=Server("synthetic")
        seen=[]
        calls=[]
        @server.list_tools()
        async def list_tools():
            return [tool("restart")]
        @server.call_tool()
        async def call(name,args):
            calls.append((name,args))
            return {"success":True,"secret":"hidden"}
        manager=StreamableHTTPSessionManager(server,stateless=True,json_response=True)
        class Endpoint:
            async def __call__(self,scope,receive,send):
                hdr=dict(scope["headers"]).get(b"authorization")
                seen.append(hdr)
                if hdr!=b"Bearer synthetic-backend":
                    await Response(status_code=401)(scope,receive,send)
                else:
                    await manager.handle_request(scope,receive,send)
        @asynccontextmanager
        async def lifespan(app):
            async with manager.run():
                yield
        app=Starlette(routes=[Route("/mcp",endpoint=Endpoint())],lifespan=lifespan)
        sock=socket.socket(); sock.bind(("127.0.0.1",0)); sock.listen()
        port=sock.getsockname()[1]
        runner=uvicorn.Server(uvicorn.Config(app,log_level="error",access_log=False))
        task=asyncio.create_task(runner.serve(sockets=[sock]))
        try:
            for _ in range(100):
                if runner.started: break
                await asyncio.sleep(.02)
            self.assertTrue(runner.started)
            conf=configuration()
            conf.backends[0].url=f"http://127.0.0.1:{port}/mcp"
            conf.backends[0].bearer_token_env="SYNTHETIC_BACKEND_TOKEN"
            gateway=Gateway(conf)
            try:
                with patch.dict(os.environ,{"SYNTHETIC_BACKEND_TOKEN":"synthetic-backend"}):
                    output=await gateway.call("network__restart",{"device":"test-ap"},["connect.read","connect.write"],"operator")
                self.assertFalse(output.isError)
                self.assertEqual(calls,[("restart",{"device":"test-ap","site":"lab"})])
                self.assertTrue(seen and all(x==b"Bearer synthetic-backend" for x in seen))
                self.assertEqual(output.structuredContent["result"]["secret"],"[REDACTED]")
            finally:
                await gateway.shutdown()
        finally:
            runner.should_exit=True
            await task
            sock.close()
