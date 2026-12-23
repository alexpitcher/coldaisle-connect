import unittest

import httpx

from coldaisle_connect.profiles import propose
from coldaisle_connect.proxmox import TOOLS, Proxmox


class ProxmoxTests(unittest.IsolatedAsyncioTestCase):
    def build(self):
        self.seen = []

        def handle(request):
            self.seen.append((request.method, request.url.path))
            if request.url.path.endswith("/cluster/resources"):
                return httpx.Response(200, json={"data": [
                    {"vmid": 200, "node": "n1", "type": "qemu", "name": "lab", "cpu": 0.1},
                    {"vmid": 201, "node": "n1", "type": "lxc", "name": "box", "cpu": 0.9}]})
            return httpx.Response(200, json={"data": "UPID:n1:0001"})

        client = httpx.AsyncClient(base_url="https://pve.example.invalid", transport=httpx.MockTransport(handle))
        self.addAsyncCleanup(client.aclose)
        return Proxmox(client)

    async def test_nothing_can_delete_or_run_commands_in_a_guest(self):
        proxmox = self.build()
        with self.assertRaises(ValueError):
            await proxmox.request("DELETE", "/nodes/n1/qemu/200")
        names = " ".join(t.name for t in TOOLS)
        for word in ("delete", "destroy", "rollback", "exec", "command", "file"):
            self.assertNotIn(word, names)

    async def test_power_and_snapshot_requests_report_a_task_not_success(self):
        proxmox = self.build()
        result = await proxmox.run("interrupt_guest", {"vmid": 200, "action": "shutdown"})
        self.assertIn("not finished", result["note"])
        self.assertEqual(self.seen[-1], ("POST", "/api2/json/nodes/n1/qemu/200/status/shutdown"))
        await proxmox.run("create_snapshot", {"vmid": 201, "name": "before"})
        self.assertEqual(self.seen[-1], ("POST", "/api2/json/nodes/n1/lxc/201/snapshot"))
        with self.assertRaises(ValueError):
            await proxmox.run("guest_agent", {"vmid": 201, "query": "get-osinfo"})
        with self.assertRaises(ValueError):
            await proxmox.run("guest_status", {"vmid": 999})
        self.assertEqual([g["vmid"] for g in await proxmox.run("top_guests", {"metric": "cpu"})], [201, 200])

    def test_interrupting_a_guest_needs_a_confirmed_plan(self):
        catalog = [{"name": t.name, "description": t.description, "schema_sha256": "a" * 64,
                    "inputSchema": t.inputSchema, "annotations": t.annotations.model_dump()} for t in TOOLS]
        tools = propose("generic", catalog, everything=True)["tools"]
        self.assertEqual(sorted(tools), sorted(t.name for t in TOOLS))
        self.assertEqual(tools["interrupt_guest"]["confirmation"], "plan")
        self.assertEqual(tools["start_guest"]["confirmation"], "direct")
        self.assertEqual(tools["guest_agent"]["risk"], "read")


if __name__ == "__main__":
    unittest.main()
