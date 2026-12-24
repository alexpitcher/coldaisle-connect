"""Manage listed containers on a Docker Engine: state, logs, lifecycle and operator-defined chores.

Settings: DOCKER_HOST (unix:///var/run/docker.sock or http URL), SERVICES_CATALOGUE (JSON), MCP_PORT (8013).

Catalogue: {"services": {"game": {"container": "mc", "actions": ["start", "stop", "restart"],
                                  "commands": {"backup": ["/usr/local/bin/backup-mc"]}}}}
With "everything": true every container on the engine can be listed, read, started, stopped, restarted,
paused and removed. Containers still cannot be created and nothing can be run inside one.

Callers choose a listed service and operation. They cannot supply an image, command, argument, mount
or privilege. A command is a fixed program the operator named, run on this host without a shell.
"""
import asyncio
import os
import struct

import httpx

from .base import Api, catalogue, client, scrub, serve, spec
from ..refused import Refused

ACTIONS = ("start", "stop", "restart")


def demux(body):
    """Docker prefixes each log chunk with an 8 byte header unless the container has a terminal."""
    out, i = [], 0
    while i + 8 <= len(body) and body[i] in (0, 1, 2) and body[i + 1:i + 4] == b"\0\0\0":
        size = struct.unpack(">I", body[i + 4:i + 8])[0]
        out.append(body[i + 8:i + 8 + size])
        i += 8 + size
    return (b"".join(out) if out else body).decode("utf-8", "replace")


class Services:
    def __init__(self, docker, services, wait_seconds=60, everything=False):
        self.everything = bool(everything)
        self.docker = Api(docker, "Docker", ("GET", "POST", "DELETE") if self.everything else ("GET", "POST"))
        self.services, self.wait = services, wait_seconds

    def tools(self):
        service = ({"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"} if self.everything
                   else {"enum": sorted(self.services)})
        out = [
            spec("list_services", "Listed services with state, health, image and what may be done to them"),
            spec("service_logs", "Recent log lines, with credentials removed", ["service"], service=service,
                 lines={"type": "integer", "minimum": 1, "maximum": 500}),
            spec("start_service", "Start a listed service and report whether it became healthy", ["service"], "write",
                 service=service),
            spec("stop_service", "Stop a listed service; its users are cut off", ["service"], "destructive", service=service),
            spec("restart_service", "Restart a listed service and check its health", ["service"], "destructive",
                 service=service),
        ]
        if self.everything:
            out += [spec("pause_service", "Freeze a container", ["service"], "write", service=service),
                    spec("unpause_service", "Resume a paused container", ["service"], "write", service=service),
                    spec("remove_service", "Delete a container. Its volumes are kept", ["service"], "destructive",
                         service=service)]
        chores = sorted({c for s in self.services.values() for c in s.get("commands", {})})
        if chores:
            out.append(spec("run_chore", "Run a chore the operator defined for a service, such as backup or redeploy",
                            ["service", "chore"], "destructive", service=service, chore={"enum": chores}))
        return out

    def entry(self, key):
        if key in self.services:
            return self.services[key]
        if not self.everything:
            raise Refused("that service is not listed")
        return {"container": key, "actions": list(ACTIONS)}

    async def state(self, key):
        found = await self.docker.get(f"/containers/{self.entry(key)['container']}/json")
        state = found.get("State", {})
        config = found.get("Config", {})
        return {"service": key, "state": state.get("Status"), "health": state.get("Health", {}).get("Status"),
                "started": state.get("StartedAt"), "restarts": found.get("RestartCount"),
                # Where it came from, so a change can be traced.
                "image": config.get("Image"), "image_id": found.get("Image"),
                "revision": (config.get("Labels") or {}).get("org.opencontainers.image.revision")}

    async def settled(self, key):
        """State once the health check has decided, or what it was when we stopped waiting."""
        deadline = asyncio.get_running_loop().time() + self.wait
        while True:
            state = await self.state(key)
            if state["health"] != "starting" or asyncio.get_running_loop().time() >= deadline:
                return state
            await asyncio.sleep(1)

    async def act(self, key, action):
        if not self.everything and action not in self.entry(key).get("actions", []):
            raise Refused(f"{action} is not permitted for this service")
        await self.docker.request("POST", f"/containers/{self.entry(key)['container']}/{action}", raw=True)
        state = await self.settled(key)
        wanted = "exited" if action == "stop" else "running"
        return {**state, "ok": state["state"] == wanted and state["health"] in (None, "healthy")}

    async def run(self, name, args):
        if name == "list_services":
            out = []
            for key, entry in sorted(self.services.items()):
                try:
                    state = await self.state(key)
                except Exception as error:
                    state = {"service": key, "state": "unknown", "error": str(error)[:200]}
                out.append({**state, "actions": entry.get("actions", []), "chores": sorted(entry.get("commands", {}))})
            if self.everything:
                known = {e["container"] for e in self.services.values()}
                for found in await self.docker.get("/containers/json", all="true"):
                    container = (found.get("Names") or ["/?"])[0].lstrip("/")
                    if container not in known:
                        out.append({"service": container, "state": found.get("State"), "image": found.get("Image"),
                                    "actions": [*ACTIONS, "pause", "unpause", "remove"]})
            return out
        key = args["service"]
        entry = self.entry(key)
        if name in {"pause_service", "unpause_service", "remove_service"}:
            if not self.everything:
                raise Refused("unknown tool")
            container = entry["container"]
            if name == "remove_service":
                await self.docker.request("DELETE", f"/containers/{container}", raw=True)
                return {"service": key, "removed": True}
            await self.docker.request("POST", f"/containers/{container}/{name.removesuffix('_service')}", raw=True)
            return await self.state(key)
        if name == "service_logs":
            reply = await self.docker.request("GET", f"/containers/{entry['container']}/logs", raw=True,
                                              params={"stdout": 1, "stderr": 1, "tail": args.get("lines", 100)})
            return {"service": key, "log": scrub(demux(reply.content))}
        if name.endswith("_service"):
            return await self.act(key, name.removesuffix("_service"))
        command = entry.get("commands", {}).get(args["chore"])
        if not command:
            raise Refused("that chore is not defined for this service")
        process = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE,
                                                       stderr=asyncio.subprocess.STDOUT, env={"PATH": "/usr/bin:/bin"})
        try:
            output, _ = await asyncio.wait_for(process.communicate(), 600)
        except TimeoutError:
            process.kill()
            raise RuntimeError("the chore exceeded ten minutes and was stopped; inspect the service") from None
        return {"service": key, "chore": args["chore"], "ok": process.returncode == 0, "exit": process.returncode,
                "output": scrub(output.decode("utf-8", "replace"), 5000), "after": await self.state(key)}


def from_environment(env):
    host = env.get("DOCKER_HOST", "unix:///var/run/docker.sock")
    if host.startswith("unix://"):
        docker = client("http://docker", transport=httpx.AsyncHTTPTransport(uds=host[7:]))
    else:
        docker = client(host)
    names = catalogue(env, "SERVICES_CATALOGUE")
    return Services(docker, names.get("services", {}), everything=names.get("everything", False))


if __name__ == "__main__":
    serve(from_environment(os.environ), 8013)
