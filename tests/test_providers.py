"""The service providers against synthetic upstreams: what they refuse matters as much as what they do."""
import asyncio
import json
import os
import sys
import tempfile
import unittest

import httpx

from coldaisle_connect.providers.base import scrub
from coldaisle_connect.providers.ci import Ci
from coldaisle_connect.providers.home import Home
from coldaisle_connect.providers.inventory import OWNER, Inventory
from coldaisle_connect.providers.monitoring import Monitoring
from coldaisle_connect.providers.services import Services
from coldaisle_connect.providers.storage import Storage, TrueNas
from coldaisle_connect.providers.vpn import Vpn
from coldaisle_connect.proxmox import Proxmox

NOW = 1_800_000_000.0
# Made-up values, assembled here so secret scanners do not mistake a fixture for a leak.
FAKE = "-".join(("not", "a", "real", "value"))
FAKE_KEY = "tskey" + "-auth-" + "SECRET"


class Upstream(unittest.IsolatedAsyncioTestCase):
    def client(self, handler):
        self.seen = []

        def record(request):
            self.seen.append(request)
            reply = handler(request)
            return reply if isinstance(reply, httpx.Response) else httpx.Response(200, json=reply)

        made = httpx.AsyncClient(base_url="http://upstream.invalid", transport=httpx.MockTransport(record))
        self.addAsyncCleanup(made.aclose)
        return made

    def methods(self):
        return [(r.method, r.url.path) for r in self.seen]


class SharedTests(unittest.TestCase):
    def test_credentials_are_removed_from_log_text(self):
        text = scrub(f"ok\nAuthorization: Bearer {FAKE}\npassword={FAKE}-two\nkey {FAKE_KEY}\ndone")
        for secret in (FAKE, "SECRET"):
            self.assertNotIn(secret, text)
        self.assertIn("done", text)


class MonitoringTests(Upstream):
    def build(self, series=(), alerts=()):
        def handle(request):
            if "alerts" in request.url.path:
                return list(alerts)
            if request.url.path == "/api/v2/silences":
                return {"silenceID": "s1"}
            return {"data": {"resultType": "vector", "result": list(series)}}

        upstream = self.client(handle)
        return Monitoring(upstream, upstream, hidden=["tenant"], clock=lambda: NOW)

    async def test_no_data_stale_and_hidden_labels(self):
        self.assertEqual((await self.build().run("query", {"query": "up"}))["state"], "no_data")
        monitoring = self.build([{"metric": {"instance": "a", "tenant": "x"}, "value": [NOW - 3600, "0"]}])
        series = (await monitoring.run("query", {"query": "up"}))["series"][0]
        self.assertEqual((series["value"], series["stale"], series["labels"]), ("0", True, {"instance": "a"}))

    async def test_two_incidents_stay_separate(self):
        alert = lambda name, service, started, silenced=(): {
            "labels": {"alertname": name, "service": service}, "startsAt": started,
            "status": {"state": "active", "silencedBy": list(silenced)}}
        monitoring = self.build(alerts=[alert("Down", "web", "2026-01-02"), alert("Slow", "web", "2026-01-01"),
                                        alert("Full", "nas", "2026-01-03", ["s1"])])
        incidents = await monitoring.run("incidents", {})
        self.assertEqual([(i["subject"], len(i["alerts"]), i["all_silenced"]) for i in incidents],
                         [("web", 2, False), ("nas", 1, True)])
        self.assertEqual(incidents[0]["alerts"][0]["labels"]["alertname"], "Slow")

    async def test_a_silence_must_be_narrow_and_expires(self):
        monitoring = self.build()
        with self.assertRaises(ValueError):
            await monitoring.run("create_silence", {"matchers": [{"name": "severity", "value": "critical"}],
                                                    "minutes": 10, "reason": "test"})
        made = await monitoring.run("create_silence", {"matchers": [{"name": "alertname", "value": "Down"}],
                                                       "minutes": 10, "reason": "test"})
        body = json.loads(self.seen[-1].content)
        self.assertEqual((made["id"], body["matchers"][0]["isRegex"]), ("s1", False))
        self.assertLess(body["startsAt"], body["endsAt"])


class CiTests(Upstream):
    JOBS = {"deploy": {"kind": "jenkins", "job": "team/deploy", "parameters": {"ENV": ["lab"]}}}

    async def test_only_listed_jobs_and_values_and_a_request_starts_once(self):
        with tempfile.TemporaryDirectory() as folder:
            state = os.path.join(folder, "state.json")
            upstream = self.client(lambda r: httpx.Response(201, headers={"location": "http://q/1"}))
            ci = Ci(self.JOBS, jenkins=upstream, state_path=state)
            for bad in ({"ENV": "prod"}, {"SCRIPT": "rm"}):
                with self.assertRaises(ValueError):
                    await ci.run("trigger", {"job": "deploy", "request_id": "r0", "parameters": bad})
            with self.assertRaises(ValueError):
                await ci.run("trigger", {"job": "other", "request_id": "r0"})
            self.assertEqual(self.seen, [])
            args = {"job": "deploy", "request_id": "r1", "parameters": {"ENV": "lab"}}
            self.assertEqual((await ci.run("trigger", args))["state"], "queued")
            self.assertTrue((await Ci(self.JOBS, jenkins=upstream, state_path=state).run("trigger", args))["repeated"])
            self.assertEqual(self.methods(), [("POST", "/job/team/job/deploy/buildWithParameters")])
            with self.assertRaises(ValueError):
                await ci.run("cancel", {"job": "deploy", "run": 1})

    async def test_a_lost_reply_is_unknown_and_not_resent(self):
        def lost(request):
            raise httpx.ReadTimeout("lost", request=request)

        ci = Ci(self.JOBS, jenkins=self.client(lost))
        args = {"job": "deploy", "request_id": "r2"}
        with self.assertRaises(httpx.ReadTimeout):
            await ci.run("trigger", args)
        again = await ci.run("trigger", args)
        self.assertEqual((again["state"], again["repeated"], len(self.seen)), ("unknown", True, 1))

    async def test_logs_are_scrubbed_and_a_foreign_run_is_refused(self):
        ci = Ci(self.JOBS, jenkins=self.client(lambda r: httpx.Response(200, text=f"token={FAKE}\nbuilt")))
        self.assertNotIn(FAKE, (await ci.run("run_log", {"job": "deploy", "run": 1}))["log"])
        github = Ci({"test": {"kind": "github", "repository": "o/r", "workflow": "test.yml", "ref": "main"}},
                    github=self.client(lambda r: {"path": ".github/workflows/release.yml"}))
        with self.assertRaises(ValueError):
            await github.run("run_status", {"job": "test", "run": 5})


class InventoryTests(Upstream):
    def build(self, records, addresses):
        self.records = records

        def handle(request):
            if "ip-addresses" in request.url.path:
                return {"results": addresses, "next": None}
            if request.url.path.endswith("/get"):
                return {"status": "ok", "response": {"records": self.records}}
            form = dict(httpx.QueryParams(request.content.decode()))
            self.records.append({"name": form["domain"], "type": form["type"], "comments": form["comments"],
                                 "rData": {"ipAddress": form.get("newIpAddress") or form["ipAddress"]}})
            return {"status": "ok"}

        upstream = self.client(handle)
        return Inventory(upstream, upstream, "t", ["lab.example"], ["192.0.2.0/24"])

    @staticmethod
    def record(name, address, comments="", kind="A"):
        return {"name": name, "type": kind, "comments": comments,
                "rData": {"ipAddress": address} if kind != "CNAME" else {"cname": address}}

    @staticmethod
    def address(address, name="", status="active"):
        return {"address": f"{address}/24", "dns_name": name, "status": {"value": status}}

    async def test_disagreements_are_classified(self):
        inventory = self.build(
            [self.record("a.lab.example", "192.0.2.1"), self.record("old.lab.example", "192.0.2.2"),
             self.record("new.lab.example", "192.0.2.9")],
            [self.address("192.0.2.5", "a.lab.example"), self.address("192.0.2.2", status="deprecated"),
             self.address("192.0.2.3", "gone.lab.example"), self.address("192.0.2.3")])
        found = await inventory.run("reconcile", {"zone": "lab.example"})
        self.assertEqual(found["conflicts"][0]["name"], "a.lab.example")
        self.assertEqual(found["stale"][0]["name"], "old.lab.example")
        self.assertEqual({(m["name"], m["absent_from"]) for m in found["missing"]},
                         {("new.lab.example", "netbox"), ("gone.lab.example", "dns")})
        self.assertEqual(found["duplicates"], [{"address": "192.0.2.3", "netbox_entries": 2}])

    async def test_publishing_is_a_dry_run_by_default_and_keeps_to_its_own_records(self):
        inventory = self.build([self.record("www.lab.example", "192.0.2.1")], [])
        args = {"name": "svc.lab.example", "zone": "lab.example", "address": "192.0.2.7"}
        self.assertFalse((await inventory.run("publish_record", args))["applied"])
        self.assertNotIn("POST", [m for m, _ in self.methods()])
        for bad in ({**args, "address": "198.51.100.1"}, {**args, "name": "svc.other.example"},
                    {**args, "name": "www.lab.example"}):
            with self.assertRaises(ValueError):
                await inventory.run("publish_record", {**bad, "apply": True})
        self.assertTrue((await inventory.run("publish_record", {**args, "apply": True}))["verified"])
        with self.assertRaises(ValueError):
            await inventory.run("set_record_state", {"name": "www.lab.example", "zone": "lab.example", "enabled": False})
        self.assertNotIn("delete", " ".join(t.name for t in inventory.tools() if not t.name.startswith("netbox_")))

    async def test_allocation_takes_one_free_address_and_is_not_repeated(self):
        held = []

        def handle(request):
            path = request.url.path
            if path.endswith("/prefixes/"):
                return {"results": [{"id": 7}]}
            if path.endswith("/available-ips/"):
                if request.method == "POST":
                    held.append(self.address("192.0.2.20", json.loads(request.content)["dns_name"]))
                    return {"address": "192.0.2.20/24"}
                return [{"address": "192.0.2.20/24"}]
            return {"results": held, "next": None}

        upstream = self.client(handle)
        inventory = Inventory(upstream, upstream, "t", ["lab.example"], ["192.0.2.0/24"])
        args = {"prefix": "192.0.2.0/24", "name": "svc.lab.example"}
        self.assertEqual((await inventory.run("allocate_address", args))["address"], "192.0.2.20")
        self.assertEqual(held, [])
        self.assertTrue((await inventory.run("allocate_address", {**args, "apply": True}))["verified"])
        self.assertFalse((await inventory.run("allocate_address", {**args, "apply": True}))["applied"])
        self.assertEqual(len(held), 1)
        with self.assertRaises(ValueError):
            await inventory.run("allocate_address", {**args, "prefix": "198.51.100.0/24"})

    async def test_allocation_uses_the_declared_range_and_refuses_when_nothing_is_free(self):
        held, free = [], []

        def handle(request):
            path = request.url.path
            if path.endswith("/prefixes/"):
                return {"results": [{"id": 7}]}
            if path.endswith("/ip-ranges/"):
                return {"results": [{"id": 9}]}
            if path.endswith("/ip-ranges/9/available-ips/"):
                return free
            if path.endswith("/available-ips/"):
                raise AssertionError("allocated outside the declared range")
            return {"results": held, "next": None}

        upstream = self.client(handle)
        inventory = Inventory(upstream, upstream, "t", ["lab.example"], ["192.0.2.0/24"], ["192.0.2.10"])
        args = {"prefix": "192.0.2.0/24", "name": "svc.lab.example", "apply": True}
        with self.assertRaisesRegex(ValueError, "no free address"):
            await inventory.run("allocate_address", args)
        free.append({"address": "192.0.2.11/24"})
        self.assertEqual((await inventory.run("allocate_address", {**args, "apply": False}))["address"], "192.0.2.11")

    async def test_netbox_objects_have_a_full_lifecycle_but_accounts_are_out_of_reach(self):
        calls = []

        def handle(request):
            calls.append((request.method, request.url.path))
            if request.method == "DELETE":
                return httpx.Response(204)
            if request.method == "POST" and b"bad" in request.content:
                return httpx.Response(400, json={"name": ["required"]})
            return {"id": 3, "name": "a"}

        upstream = self.client(handle)
        inventory = Inventory(upstream, upstream, "t", ["lab.example"], ["192.0.2.0/24"])
        made = {"object_type": "dcim/devices", "data": {"name": "a"}}
        await inventory.run("netbox_create", made)
        await inventory.run("netbox_update", {**made, "id": 3})
        gone = await inventory.run("netbox_delete", {"object_type": "dcim/devices", "id": 3})
        self.assertEqual(gone["was"]["name"], "a")
        self.assertEqual([m for m, _ in calls], ["POST", "PATCH", "GET", "DELETE"])
        with self.assertRaisesRegex(ValueError, "required"):
            await inventory.run("netbox_create", {"object_type": "dcim/devices", "data": {"name": "bad"}})
        for blocked in ("users/users", "users/tokens", "extras/webhooks", "dcim/../users"):
            with self.assertRaisesRegex(ValueError, "not managed"):
                await inventory.run("netbox_create", {"object_type": blocked, "data": {}})

    async def test_dependencies_follow_chains(self):
        inventory = self.build([self.record("app.lab.example", "web.lab.example", kind="CNAME"),
                                self.record("web.lab.example", "192.0.2.1")], [])
        found = await inventory.run("dependencies", {"target": "192.0.2.1", "zone": "lab.example"})
        self.assertEqual([r["name"] for r in found["dependents"]], ["web.lab.example", "app.lab.example"])


class ServiceTests(Upstream):
    def build(self, commands=None, status="running"):
        upstream = self.client(lambda r: httpx.Response(204) if r.method == "POST" else {
            "State": {"Status": status, "Health": {"Status": "healthy"}}, "Config": {"Image": "img:1"}, "Image": "sha256:a"})
        return Services(upstream, {"game": {"container": "mc", "actions": ["restart"], "commands": commands or {}}}, 0)

    async def test_only_listed_services_actions_and_chores(self):
        services = self.build({"backup": [sys.executable, "-c", f"print('saved token={FAKE}')"]})
        self.assertTrue((await services.run("restart_service", {"service": "game"}))["ok"])
        with self.assertRaises(ValueError):
            await services.run("stop_service", {"service": "game"})
        with self.assertRaises(ValueError):
            await services.run("restart_service", {"service": "database"})
        done = await services.run("run_chore", {"service": "game", "chore": "backup"})
        self.assertTrue(done["ok"])
        self.assertNotIn(FAKE, done["output"])
        with self.assertRaises(ValueError):
            await services.run("run_chore", {"service": "game", "chore": "wipe"})
        schema = json.dumps([t.inputSchema for t in services.tools()])
        for field in ("image", "command", "mount", "privileged"):
            self.assertNotIn(f'"{field}"', schema)


class HomeTests(Upstream):
    def build(self, read=("sensor.*", "lock.*", "cover.*"), control=("light.desk", "switch.gate", "light.gone")):
        self.states = {"light.desk": ("off", {}), "switch.gate": ("off", {"device_class": "garage"}),
                       "light.gone": ("unavailable", {}), "lock.front": ("locked", {})}

        def handle(request):
            if request.method == "POST":
                entity = json.loads(request.content)["entity_id"]
                self.states[entity] = ("on" if request.url.path.endswith("turn_on") else "off", self.states[entity][1])
                return []
            entity = request.url.path.rsplit("/", 1)[-1]
            state, attributes = self.states[entity]
            return {"entity_id": entity, "state": state, "attributes": attributes}

        return Home(self.client(handle), read, control)

    async def test_a_listed_light_switches_and_reads_back(self):
        home = self.build()
        done = await home.run("turn_on", {"entity": "light.desk"})
        self.assertEqual((done["before"], done["after"], done["verified"]), ("off", "on", True))

    async def test_sensitive_unsafe_unlisted_and_unavailable_are_refused(self):
        home = self.build()
        for name, entity in (("entity_state", "lock.front"), ("turn_on", "switch.gate"), ("turn_on", "light.other"),
                             ("turn_on", "light.gone")):
            with self.assertRaises(ValueError, msg=entity):
                await home.run(name, {"entity": entity})
        self.assertNotIn("POST", [m for m, _ in self.methods()])

    def full(self):
        self.stored = {}

        def handle(request):
            path = request.url.path
            if path.startswith("/api/config/"):
                if request.method == "POST":
                    self.stored[path] = json.loads(request.content)
                elif request.method == "DELETE":
                    self.stored.pop(path)
                return self.stored.get(path, {})
            if path.startswith("/api/services/"):
                return [{"entity_id": "fan.bedroom", "state": "on"}]
            return {"entity_id": "lock.front", "state": "locked", "attributes": {"percentage": 40, "access_token": "x"}}

        return Home(self.client(handle), (), (), everything=True)

    async def test_full_control_calls_services_and_edits_automations(self):
        home = self.full()
        done = await home.run("call_service", {"domain": "fan", "service": "set_percentage",
                                               "data": {"entity_id": "fan.bedroom", "percentage": 40}})
        self.assertEqual(done["changed"], [{"entity": "fan.bedroom", "state": "on"}])
        seen = await home.run("entity_state", {"entity": "lock.front"})
        self.assertEqual(seen["attributes"], {"percentage": 40})
        self.assertTrue(seen["controllable"])
        key = {"kind": "automation", "key": "123"}
        self.assertTrue((await home.run("save_config", {**key, "config": {"alias": "Fan"}}))["verified"])
        self.assertEqual(await home.run("get_config", key), {"alias": "Fan"})
        await home.run("delete_config", key)
        self.assertEqual(self.stored, {})

    async def test_disruptive_services_need_the_destructive_tool(self):
        home = self.full()
        for domain, service in (("homeassistant", "restart"), ("hassio", "addon_stop"), ("shell_command", "anything")):
            with self.assertRaises(ValueError):
                await home.run("call_service", {"domain": domain, "service": service})
        with self.assertRaises(ValueError):
            await home.run("system_service", {"domain": "light", "service": "turn_on"})
        risks = {t.name: t.annotations.destructiveHint for t in home.tools()}
        self.assertTrue(risks["system_service"] and risks["delete_config"])
        self.assertFalse(risks["call_service"])

    async def test_without_full_control_there_is_no_general_service_call(self):
        names = {t.name for t in self.build().tools()}
        self.assertFalse(names & {"call_service", "system_service", "save_config", "delete_config"})


class FullControlTests(Upstream):
    async def test_any_container_can_be_stopped_and_removed_but_not_created(self):
        def handle(request):
            if request.url.path.endswith("/containers/json"):
                return [{"Names": ["/web"], "State": "running", "Image": "x"}]
            return {"State": {"Status": "exited"}, "Config": {}}

        services = Services(self.client(handle), {}, everything=True)
        self.assertEqual((await services.run("list_services", {}))[0]["service"], "web")
        self.assertTrue((await services.run("stop_service", {"service": "web"}))["ok"])
        self.assertTrue((await services.run("remove_service", {"service": "web"}))["removed"])
        self.assertFalse(any("create" in t.name for t in services.tools()))

    async def test_any_jenkins_job_runs_with_any_parameters(self):
        ci = Ci({}, jenkins=self.client(lambda request: {}), everything=True)
        done = await ci.run("trigger", {"job": "folder/build", "request_id": "a", "parameters": {"X": "1"}})
        self.assertEqual(done["state"], "queued")
        self.assertEqual(self.methods()[-1], ("POST", "/job/folder/job/build/buildWithParameters"))
        with self.assertRaises(ValueError):
            await ci.run("delete_job", {"job": "../x"})

    async def test_any_dns_record_can_be_changed_and_deleted(self):
        sent = []

        def handle(request):
            sent.append((request.url.path, request.content.decode()))
            return {"status": "ok"}

        inventory = Inventory(self.client(handle), self.client(handle), "tok", [""], ["10.0.0.0/8"], everything=True)
        await inventory.run("dns_delete_record", {"zone": "lab.example", "name": "a.lab.example", "type": "A",
                                                  "data": {"ipAddress": "10.0.0.1", "token": "other"}})
        self.assertEqual(sent[-1][0], "/api/zones/records/delete")
        self.assertIn("token=tok", sent[-1][1])

    async def test_any_vpn_device_can_be_changed_and_the_policy_replaced(self):
        def handle(request):
            if request.url.path.endswith("/devices"):
                return {"devices": [{"id": "1", "hostname": "nas"}]}
            return {}

        vpn = Vpn(self.client(handle), "-", [], [], None, everything=True)
        await vpn.run("update_device", {"device": "nas", "change": "set_tags", "value": ["tag:lab"]})
        self.assertEqual(self.methods()[-1], ("POST", "/api/v2/device/1/tags"))
        await vpn.run("set_policy", {"policy": {"acls": []}})
        risk = {t.name: t.annotations.destructiveHint for t in vpn.tools()}
        self.assertTrue(risk["set_policy"] and risk["disrupt_device"])

    async def test_storage_management_is_typed_and_destructive_steps_are_separate(self):
        truenas = TrueNas("ws://nas.invalid", "key", connect=None)
        storage = Storage(truenas, everything=True)
        with self.assertRaises(ValueError):
            await storage.run("storage_action", {"action": "stop_service", "target": "cifs"})
        with self.assertRaises(ValueError):
            await truenas.call("user.create", {})
        risk = {t.name: t.annotations.destructiveHint for t in storage.tools()}
        self.assertTrue(risk["storage_delete"] and risk["storage_disrupt"])
        self.assertNotIn("storage_delete", {t.name for t in Storage(TrueNas("ws://x", "k")).tools()})

    async def test_guest_size_changes_and_clones_are_opt_in_and_spare_protected_guests(self):
        config = {"cores": 2}

        def handle(request):
            if request.url.path.endswith("/cluster/resources"):
                return {"data": [{"vmid": 101, "node": "n", "type": "qemu"}, {"vmid": 125, "node": "n", "type": "qemu"}]}
            if request.method == "PUT":
                config["cores"] = int(dict(p.split("=") for p in request.content.decode().split("&"))["cores"])
            return {"data": config}

        pve = Proxmox(self.client(handle), protected=[125], everything=True)
        done = await pve.run("update_guest", {"vmid": 101, "settings": {"cores": 4}})
        self.assertTrue(done["verified"])
        for name, args in (("update_guest", {"vmid": 125, "settings": {"cores": 4}}),
                           ("update_guest", {"vmid": 101, "settings": {"args": "-x"}}),
                           ("clone_guest", {"vmid": 101, "new_vmid": 125, "name": "x"})):
            with self.assertRaises(ValueError):
                await pve.run(name, args)
        self.assertNotIn("update_guest", [t.name for t in Proxmox(self.client(handle)).tools()])

        with self.assertRaises(ValueError):
            await Proxmox(self.client(handle)).request("PUT", "/nodes/n/qemu/101/config")


class Socket:
    def __init__(self, results):
        self.results, self.sent = results, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def send(self, text):
        self.sent.append(json.loads(text))

    async def recv(self):
        last = self.sent[-1]
        result = True if last["method"].startswith("auth.") else self.results[last["method"]]
        return json.dumps({"id": last["id"], "result": result})


class StorageTests(unittest.IsolatedAsyncioTestCase):
    def build(self, results):
        self.socket = Socket(results)
        return Storage(TrueNas("ws://nas.invalid", "key", connect=lambda url, **kw: self.socket), shares=["media"],
                       clock=lambda: NOW)

    async def test_restricted_shares_are_not_listed(self):
        storage = self.build({"sharing.smb.query": [{"name": "media", "enabled": True, "path": "/mnt/a"},
                                                    {"name": "payroll", "enabled": True}],
                              "sharing.nfs.query": []})
        out = await storage.run("shares", {})
        self.assertEqual([s["share"] for s in out], ["media"])
        self.assertNotIn("/mnt", json.dumps(out))

    async def test_stale_and_failed_protection_and_no_job_arguments(self):
        storage = self.build({"pool.snapshottask.query": [
            {"dataset": "tank/a", "enabled": True, "state": {"state": "FINISHED", "datetime": {"$date": (NOW - 10**6) * 1000}}}],
            "replication.query": [{"name": "off-site", "enabled": True, "state": {"state": "ERROR"}}],
            "core.get_jobs": [{"id": 1, "method": "x", "state": "FAILED", "arguments": [FAKE],
                               "error": f"password={FAKE} rejected"}]})
        tasks = await storage.run("protection", {})
        self.assertEqual([(t["stale"], t["failed"]) for t in tasks], [(True, False), (True, True)])
        self.assertNotIn(FAKE, json.dumps(await storage.run("storage_jobs", {})))
        with self.assertRaises(ValueError):
            await storage.truenas.call("pool.delete")


class VpnTests(Upstream):
    def build(self, folder):
        self.devices = [{"nodeId": "n1", "hostname": "lab-1", "expires": "2027-02-01T00:00:00Z", "enabledRoutes": []},
                        {"nodeId": "n2", "hostname": "router", "keyExpiryDisabled": True, "enabledRoutes": ["192.0.2.0/24"]}]

        def handle(request):
            if request.method == "DELETE":
                self.devices = [d for d in self.devices if d["nodeId"] != request.url.path.rsplit("/", 1)[-1]]
                return httpx.Response(200)
            if request.method == "POST":
                return {"id": "k1", "key": FAKE_KEY, "expires": "2027-01-01T00:00:00Z"}
            if request.url.path.endswith("/keys/enrol1"):
                return {"id": "enrol1", "capabilities": {"devices": {"create": {"reusable": False}}}}
            if request.url.path.endswith("/keys/api1"):
                return {"id": "api1", "description": "automation"}
            if request.url.path.endswith("/keys"):
                return {"keys": [{"id": "enrol1"}, {"id": "api1"}]}
            return {"devices": self.devices}

        return Vpn(self.client(handle), "-", ["lab-*"], ["tag:lab"], folder, clock=lambda: NOW)

    async def test_enrolment_key_goes_to_a_private_file_only(self):
        with tempfile.TemporaryDirectory() as folder:
            made = await self.build(folder).run("create_enrolment", {"tag": "tag:lab", "purpose": "new laptop"})
            self.assertNotIn("SECRET", json.dumps(made))
            self.assertEqual(os.stat(made["delivered_to"]).st_mode & 0o777, 0o600)
            self.assertFalse(json.loads(self.seen[-1].content)["capabilities"]["devices"]["create"]["reusable"])

    async def test_a_key_that_cannot_be_delivered_is_cancelled(self):
        vpn = self.build("/nonexistent-folder")
        with self.assertRaises(RuntimeError) as failure:
            await vpn.run("create_enrolment", {"tag": "tag:lab", "purpose": "new laptop"})
        self.assertNotIn("SECRET", str(failure.exception))
        self.assertEqual(self.methods()[-1], ("DELETE", "/api/v2/tailnet/-/keys/k1"))

    async def test_only_listed_peers_are_removed(self):
        vpn = self.build(None)
        with self.assertRaises(ValueError):
            await vpn.run("revoke_device", {"device": "router"})
        self.assertTrue((await vpn.run("revoke_device", {"device": "lab-1"}))["removed"])
        self.assertNotIn("create_enrolment", [t.name for t in vpn.tools()])

    async def test_api_tokens_in_the_key_list_are_left_alone(self):
        vpn = self.build(None)
        self.assertEqual([k["id"] for k in await vpn.run("enrolments", {})], ["enrol1"])
        with self.assertRaises(ValueError):
            await vpn.run("revoke_enrolment", {"id": "api1"})
        self.assertNotIn("DELETE", [method for method, _ in self.methods()])
        self.assertTrue((await vpn.run("revoke_enrolment", {"id": "enrol1"}))["cancelled"])


class BackupTests(Upstream):
    def build(self):
        self.config = {"net0": "virtio=02:00:00:00:00:01,bridge=vmbr0", "cores": 2}

        def handle(request):
            path = request.url.path
            if path.endswith("/cluster/resources"):
                return {"data": [{"vmid": 100, "node": "n1", "type": "qemu"}, {"vmid": 9000, "node": "n1", "type": "qemu"}]}
            if path.endswith("/config"):
                if request.method == "PUT":
                    self.config.update(dict(httpx.QueryParams(request.content.decode())))
                return {"data": self.config}
            return {"data": "UPID:n1:1"}

        return Proxmox(self.client(handle), range(9000, 9100), protected=[100])

    async def test_restores_never_overwrite_and_start_only_unplugged(self):
        proxmox = self.build()
        args = {"node": "n1", "volid": "store:backup/vzdump-qemu-100-x.vma.zst", "storage": "local"}
        for vmid in (100, 9000):
            with self.assertRaises(ValueError):
                await proxmox.run("restore_backup", {**args, "vmid": vmid})
        await proxmox.run("restore_backup", {**args, "vmid": 9001})
        sent = dict(httpx.QueryParams(self.seen[-1].content.decode()))
        self.assertEqual((sent["unique"], sent["start"], "force" in sent), ("1", "0", False))
        with self.assertRaises(ValueError):
            await proxmox.run("start_guest", {"vmid": 9000, "action": "start"})
        self.assertTrue((await proxmox.run("isolate_restore", {"vmid": 9000}))["isolated"])
        await proxmox.run("start_guest", {"vmid": 9000, "action": "start"})

    async def test_protected_guests_are_not_powered_and_only_rehearsal_config_changes(self):
        proxmox = self.build()
        with self.assertRaises(ValueError):
            await proxmox.run("interrupt_guest", {"vmid": 100, "action": "stop"})
        with self.assertRaises(ValueError):
            await proxmox.request("PUT", "/nodes/n1/qemu/100/config")
        with self.assertRaises(ValueError):
            await proxmox.run("isolate_restore", {"vmid": 100})
