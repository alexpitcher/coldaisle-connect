#!/usr/bin/env python3
"""Discovery, denial and read timings against a running server. Writes nothing.

    CONNECT_URL=https://... CONNECT_TOKEN=... python scripts/smoke.py --read NAME ... --runs 10
"""
import argparse
import asyncio
import os
import time

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


def spread(values):
    values = sorted(values)
    return f"n={len(values)} p50={values[(len(values) - 1) // 2]:.0f}ms p95={values[min(len(values) - 1, int(len(values) * .95))]:.0f}ms"


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--read", nargs="*", default=[], help="read-only tools that take no arguments")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--concurrent", type=int, default=8)
    args = parser.parse_args()
    token = os.environ.get("CONNECT_TOKEN")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    failures = 0
    async with httpx.AsyncClient(headers=headers, timeout=90) as http:
        async with streamable_http_client(os.environ.get("CONNECT_URL", "http://127.0.0.1:8765/mcp"), http_client=http) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()
                start = time.monotonic()
                tools = {t.name: t for t in (await session.list_tools()).tools}
                print(f"discovery: {len(tools)} tools in {(time.monotonic() - start) * 1000:.0f}ms")

                async def timed(name, expect_error=False):
                    nonlocal failures
                    began = time.monotonic()
                    try:
                        ok = (await session.call_tool(name, {})).isError == expect_error
                    except Exception:
                        ok = False
                    failures += not ok
                    return (time.monotonic() - began) * 1000

                print("denied call:", spread([await timed("not__a_tool", True) for _ in range(args.runs)]))
                for name in args.read:
                    if name not in tools or not tools[name].annotations.readOnlyHint:
                        print(f"{name}: skipped, not an advertised read")
                        failures += 1
                        continue
                    print(f"{name} serial:", spread([await timed(name) for _ in range(args.runs)]))
                    print(f"{name} x{args.concurrent}:", spread(await asyncio.gather(*(timed(name) for _ in range(args.concurrent)))))
    print("failures:", failures)
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    asyncio.run(main())
