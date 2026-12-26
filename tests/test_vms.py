"""A build reaches a usable guest once, resumes after a failure and refuses what does not fit."""
import asyncio
import json
import tempfile
import unittest
from urllib.parse import parse_qs

import httpx

from coldaisle_connect.providers.vms import STEPS, Vms
from coldaisle_connect.refused import Refused

SITE = {"api": "https://pve.invalid", "token_env": "T", "node": "n1", "template": 8001, "storage": "fast",
        "bridge": "vmbr0", "vlan": 20, "prefix": "192.0.2.0/24", "gateway": "192.0.2.1", "nameserver": "192.0.2.53",
        "zone": "lab.invalid", "vmids": [500, 510], "netbox_cluster": "c1", "keep_free_mb": 1024,
        "pool": "built", "login_keys": ["ssh-ed25519 AAAA owner"]}
REQUEST = {"name": "web1", "site": "one", "size": "small", "profile": "docker", "purpose": "a test"}


class Estate:
    """Fake Proxmox, NetBox and DNS that remember what was written."""

    def __init__(self):
        self.guests = {8001: {"vmid": 8001, "name": "tpl", "template": 1}}
        self.writes, self.netbox, self.records, self.free, self.tags = [], {}, [], 64, "connect-built"

    def handler(self, request):
        path, method = request.url.path, request.method
        body = {k: v[0] for k, v in parse_qs(request.content.decode()).items()} if request.content[:1] not in (b"{", b"") else (
            json.loads(request.content) if request.content else {})
        if method != "GET":
            self.writes.append((method, path, body))

        def data(value):
            return httpx.Response(200, json={"data": value})

        def results(items):
            return httpx.Response(200, json={"count": len(items), "results": items, "next": None})

        if method == "DELETE":
            if "/qemu/" in path:
                del self.guests[int(path.rsplit("/", 1)[1])]
                return data(None)
            self.netbox.pop("vm" if "virtual-machines" in path else "ip", None)
            return httpx.Response(204)
        if path == "/api/zones/records/update":
            self.records[0]["disabled"] = body.get("disable") == "true"
            return httpx.Response(200, json={"status": "ok"})

        if path == "/api2/json/cluster/resources":
            return data(list(self.guests.values()))
        if path == "/api2/json/nodes/n1/status":
            return data({"memory": {"available": self.free * 2**30}})
        if path.endswith("/clone"):
            self.guests[int(body["newid"])] = {"vmid": int(body["newid"]), "name": body["name"]}
            return data(None)
        if path.endswith("/config"):
            return data({"cicustom": "vendor=x", "virtio0": "fast:disk,size=32G", "tags": self.tags}
                        if method == "GET" else None)
        if path.endswith("/status/current"):
            return data({"status": "stopped"})
        if path.endswith(("/status/start", "/status/stop")):
            return data(None)
        if path == "/api2/json/cluster/backup":
            return data([{"id": "nightly", "pool": "built", "schedule": "02:30"}])
        if path == "/api/virtualization/virtual-machines/":
            if method == "POST":
                self.netbox["vm"] = {"id": 7, **body}
                return httpx.Response(201, json=self.netbox["vm"])
            return results([self.netbox["vm"]] if "vm" in self.netbox else [])
        if path == "/api/virtualization/clusters/":
            return results([{"id": 3}])
        if path == "/api/virtualization/interfaces/":
            return httpx.Response(201, json={"id": 9}) if method == "POST" else results([])
        if path == "/api/ipam/prefixes/":
            return results([{"id": 1}])
        if path == "/api/ipam/prefixes/1/available-ips/":
            if method == "POST":
                self.netbox["ip"] = {"id": 5, "address": "192.0.2.40/24", "dns_name": body["dns_name"], "status": {}}
                return httpx.Response(201, json=self.netbox["ip"])
            return httpx.Response(200, json=[{"address": "192.0.2.40/24"}])
        if path == "/api/ipam/ip-addresses/":
            return results([self.netbox["ip"]] if "ip" in self.netbox else [])
        if path == "/api/zones/records/get":
            return httpx.Response(200, json={"status": "ok", "response": {"records": self.records}})
        if path == "/api/zones/records/add":
            self.records.append({"name": body["domain"], "type": "A", "rData": {"ipAddress": body["ipAddress"]},
                                 "comments": body["comments"]})
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(200, json={})


class Ssh:
    def __init__(self):
        self.scripts, self.fail = [], False

    async def public_key(self):
        return "ssh-ed25519 BBBB connect"

    async def guest(self, name, address, user, script, timeout=900):
        self.scripts.append(script)
        return (1, "apt broke") if self.fail and "apt-get" in script else (0, "")


class VmsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.estate, self.ssh = Estate(), Ssh()
        transport = httpx.MockTransport(self.estate.handler)

        def http():
            return httpx.AsyncClient(transport=transport, base_url="https://x.invalid")

        self.vms = Vms({"one": SITE}, http(), http(), "d", folder.name, ssh=self.ssh, clients={("one", "T"): http()}, pause=0)

    async def finish(self, request=REQUEST):
        await self.vms.run("build", request)
        await self.vms.tasks[request["name"]]
        return await self.vms.run("build_status", {"name": request["name"]})

    def clones(self):
        return [w for w in self.estate.writes if w[1].endswith("/clone")]

    async def test_one_request_gives_a_reachable_recorded_backed_up_guest(self):
        result = await self.finish()
        self.assertEqual((result["state"], result["error"], result["finished_steps"]), ("succeeded", None, list(STEPS)))
        self.assertEqual((result["login"], result["address"], result["vmid"]), ("ssh user@web1.lab.invalid", "192.0.2.40", 500))
        config = next(w[2] for w in self.estate.writes if w[1].endswith("/500/config"))
        self.assertEqual(config["ipconfig0"], "ip=192.0.2.40/24,gw=192.0.2.1")
        self.assertEqual(config["delete"], "cicustom")
        self.assertIn("owner", config["sshkeys"].replace("%20", " "))
        self.assertIn("docker.io", self.ssh.scripts[-1])
        self.assertEqual(self.clones()[0][2]["pool"], "built")
        self.assertIn("nightly", result["backup"])
        self.assertIn(("PATCH", "/api/virtualization/virtual-machines/7/", {"status": "active"}), self.estate.writes)
        await self.vms.run("build", REQUEST)
        self.assertEqual(len(self.clones()), 1)

    async def test_a_failed_build_says_where_and_resumes_without_cloning_again(self):
        self.ssh.fail = True
        result = await self.finish()
        self.assertEqual((result["state"], result["next_step"]), ("failed", "setup"))
        self.assertIn("apt broke", result["error"])
        self.ssh.fail = False
        self.assertEqual((await self.finish())["state"], "succeeded")
        self.assertEqual(len(self.clones()), 1)

    async def test_nothing_is_written_when_it_cannot_fit_or_the_name_is_taken(self):
        self.estate.free = 4
        with self.assertRaises(Refused):
            await self.vms.run("build", REQUEST)
        self.estate.free = 64
        self.estate.guests[900] = {"vmid": 900, "name": "web1"}
        with self.assertRaises(Refused):
            await self.vms.run("build", REQUEST)
        self.assertEqual(self.estate.writes, [])
        rows = await self.vms.run("sites", {})
        self.assertTrue(rows[0]["ready"])

    async def test_scripts_run_only_in_a_vm_this_server_built(self):
        with self.assertRaises(Refused):
            await self.vms.run("run", {"name": "web1", "script": "id"})
        await self.finish()
        result = await self.vms.run("run", {"name": "web1", "script": "id"})
        self.assertEqual((result["state"], result["exit_code"], self.ssh.scripts[-1]), ("succeeded", 0, "id\n"))
        self.estate.guests[500]["name"] = "something-else"
        with self.assertRaises(Refused):
            await self.vms.run("run", {"name": "web1", "script": "id"})

    async def test_free_memory_is_read_on_nodes_without_an_available_figure(self):
        handler = self.estate.handler

        def older(request):
            if request.url.path == "/api2/json/nodes/n1/status":
                return httpx.Response(200, json={"data": {"memory": {"total": 16 * 2**30, "used": 14 * 2**30, "free": 1}}})
            return handler(request)

        self.vms.clients[("one", "T")] = httpx.AsyncClient(transport=httpx.MockTransport(older), base_url="https://x.invalid")
        self.assertEqual((await self.vms.run("sites", {}))[0]["sizes_that_fit"], ["tiny"])

    async def test_a_site_without_managed_dns_gives_an_address_to_log_in_to(self):
        self.vms.sites["one"] = {**SITE, "dns": False}
        result = await self.finish()
        self.assertEqual((result["state"], result["login"]), ("succeeded", "ssh user@192.0.2.40"))
        self.assertEqual(self.estate.records, [])

    async def test_retiring_removes_only_what_this_server_built(self):
        with self.assertRaises(Refused):
            await self.vms.run("retire", {"name": "web1"})
        await self.finish()
        self.estate.tags = "someone-elses"
        result = await self.vms.run("retire", {"name": "web1"})
        self.assertEqual(result["state"], "retire_failed")
        self.assertIn(500, self.estate.guests)
        self.assertIn("vm", self.estate.netbox)
        self.estate.tags = "connect-built"
        result = await self.vms.run("retire", {"name": "web1"})
        self.assertEqual((result["state"], result["error"]), ("retired", None))
        self.assertNotIn(500, self.estate.guests)
        self.assertEqual(self.estate.netbox, {})
        self.assertTrue(self.estate.records[0]["disabled"])
        self.assertEqual((await self.finish())["state"], "succeeded")

    async def test_a_name_cannot_be_reused_for_a_different_request(self):
        await self.finish()
        with self.assertRaises(Refused):
            await self.vms.run("build", {**REQUEST, "size": "large"})
