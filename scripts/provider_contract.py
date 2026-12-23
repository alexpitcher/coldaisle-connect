"""Check curated profiles against the real pinned provider servers, without credentials.

Usage: provider_contract.py mist|unifi|unifi-key /path/to/provider-executable
Starts the provider on loopback with placeholder settings, lists its tools and
fails if any curated policy no longer matches an advertised schema.
"""
import asyncio
import os
import subprocess
import sys
import time

from coldaisle_connect.config import Backend, Rule
from coldaisle_connect.operator import inspect_backend
from coldaisle_connect.profiles import propose

PORT = 18900
ID = "11111111-1111-1111-1111-111111111111"
MAC = "02:00:00:00:00:01"


def command(provider, executable):
    env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/tmp")}
    if provider == "mist":
        env |= {"MISTMCP_ENABLE_WRITE_TOOLS": "true", "MISTMCP_DISABLE_ELICITATION": "true"}
        return [executable, "-t", "http", "--host", "127.0.0.1", "--port", str(PORT)], env
    if provider == "unifi-key":
        env |= {"MCP_TRANSPORT": "streamable-http", "MCP_HOST": "127.0.0.1", "MCP_PORT": str(PORT), "STUB_MODE": "true",
                "MCP_UNIFI_AUTH_REQUIRED": "false"}
        return [executable], env
    env |= {"UNIFI_NETWORK_HOST": "127.0.0.1", "UNIFI_NETWORK_PORT": "9", "UNIFI_NETWORK_API_KEY": "placeholder",
            "UNIFI_MCP_HTTP_ENABLED": "true", "UNIFI_MCP_HTTP_TRANSPORT": "streamable-http",
            "UNIFI_MCP_HOST": "127.0.0.1", "UNIFI_MCP_PORT": str(PORT), "UNIFI_MCP_HTTP_FORCE": "true",
            "UNIFI_MCP_STDIO_ENABLED": "false", "UNIFI_TOOL_REGISTRATION_MODE": "eager"}
    return [executable], env


async def observe():
    backend = Backend(namespace="contract", url=f"http://127.0.0.1:{PORT}/mcp", tools={})
    deadline = time.monotonic() + 30
    while True:
        try:
            return await inspect_backend(backend)
        except Exception:
            if time.monotonic() > deadline:
                raise
            await asyncio.sleep(0.5)  # until the listener accepts


def main():
    provider, executable = sys.argv[1], sys.argv[2]
    arguments, env = command(provider, executable)
    process = subprocess.Popen(arguments, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        catalog = asyncio.run(observe())
    finally:
        process.terminate()
        process.wait(timeout=10)
    sets = [{"org": ID, "site": ID, "target": ID, "wlans": [ID]}] if provider == "mist" else [{"target": MAC, "wlans": ["0" * 24], "clients": [MAC], **({"networks": ["2" * 24]} if provider == "unifi-key" else {})},
                                                             {"target": MAC, "ports": [10], "port_profiles": ["1" * 24]}]
    failed = False
    for arguments in sets:
        proposal = propose(provider, catalog, **arguments)
        for rule in proposal["tools"].values():
            Rule.model_validate(rule)
        print(f"{provider}: {len(proposal['tools'])} policies matched, skipped {proposal['skipped']}")
        failed = failed or bool(proposal["skipped"]) or not proposal["tools"]
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
