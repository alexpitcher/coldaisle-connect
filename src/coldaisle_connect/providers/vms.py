"""Build a usable VM in one operation: address, inventory, clone, first login, DNS and backup.

Sites are configuration (VMS_SITES, a JSON file); nothing here names one. A build runs in the background,
records each finished step and, asked again with the same request, carries on from where it stopped. It
never clones twice and only ever changes the guest it made.

Settings: VMS_SITES, VMS_STATE (directory), NETBOX_URL, NETBOX_TOKEN, DNS_URL, DNS_TOKEN, MCP_PORT (8017),
and one environment variable per token named by a site's token_env.
"""
import asyncio
import ipaddress
import json
import os
import re
import ssl
from pathlib import Path
from urllib.parse import quote

from .base import Api, catalogue, client, scrub, serve, spec
from .inventory import Inventory
from ..refused import Refused

LABEL = {"type": "string", "pattern": r"^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$"}
SIZES = {"tiny": (1, 1024, 32), "small": (2, 4096, 32), "medium": (4, 8192, 64), "large": (8, 16384, 128)}
BASE = "qemu-guest-agent curl htop ncdu net-tools"
PROFILES = {
    "plain": f"apt-get install -y {BASE}",
    "docker": f"apt-get install -y {BASE} docker.io docker-compose-v2 && usermod -aG docker \"$SUDO_USER\"",
}
STEPS = ("address", "inventory", "clone", "configure", "start", "setup", "dns", "backup", "finish")


class Ssh:
    """The provider's own login to guests it built. The key never leaves the state directory."""

    def __init__(self, state):
        self.state, self.key = Path(state), Path(state) / "id_ed25519"

    async def run(self, *argv, stdin=None, timeout=900):
        process = await asyncio.create_subprocess_exec(
            *argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            output, _ = await asyncio.wait_for(process.communicate(stdin), timeout)
        except TimeoutError:
            process.kill()
            return 124, "timed out"
        return process.returncode, output.decode(errors="replace")

    async def public_key(self):
        if not self.key.exists():
            code, out = await self.run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "coldaisle-connect-vms",
                                       "-f", str(self.key))
            if code:
                raise RuntimeError("could not create the guest key: " + scrub(out, 200))
        return self.key.with_suffix(".pub").read_text().strip()

    async def guest(self, name, address, user, script, timeout=900):
        # A new guest has no known host key; it is recorded on first use, per build, and checked after.
        return await self.run(
            "ssh", "-i", str(self.key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={self.state / (name + '.hosts')}",
            f"{user}@{address}", "sudo sh -s", stdin=script.encode(), timeout=timeout)


class Vms:
    def __init__(self, sites, netbox, dns, dns_token, state, ssh=None, clients=None, pause=5):
        self.sites, self.state, self.pause = sites, Path(state), pause
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.netbox = Api(netbox, "NetBox", ("GET", "POST", "PATCH", "DELETE"))
        zones = [s["zone"] for s in sites.values()]
        prefixes = [s["prefix"] for s in sites.values()]
        ranges = [s["range_start"] for s in sites.values() if s.get("range_start")]
        self.inventory = Inventory(netbox, dns, dns_token, zones, prefixes, ranges, everything=False)
        self.ssh = ssh or Ssh(state)
        self.clients = clients or {}
        self.tasks, self.starting = {}, asyncio.Lock()
        self.commands, self.grace = {}, 20

    def tools(self):
        site = {"enum": sorted(self.sites)} if self.sites else LABEL
        return [
            spec("sites", "Where a VM can be built, what each site offers and why one cannot take a build"),
            spec("build", "Build a VM you can log in to: address, NetBox, clone, packages, DNS and backup. "
                 "Returns at once; follow it with build_status. Repeating the same request resumes a failed build",
                 ["name", "site", "size", "profile", "purpose"], "write", name=LABEL, site=site,
                 size={"enum": sorted(SIZES), "description": "tiny 1 CPU/1 GiB/32 GiB, small 2/4/32, medium 4/8/64, large 8/16/128"},
                 profile={"enum": sorted(PROFILES)}, purpose={"type": "string", "minLength": 3, "maxLength": 200}),
            spec("build_status", "Progress and result of a build, or every build", name=LABEL),
            spec("run", "Run a shell script as root inside a VM this server built. The operator sees the whole script "
                 "before it runs. Waits briefly; follow a longer one with run_status", ["name", "script"], "destructive",
                 name=LABEL, script={"type": "string", "minLength": 1, "maxLength": 20000},
                 timeout={"type": "integer", "minimum": 10, "maximum": 1800}),
            spec("run_status", "Exit code and output of the last script run in a built VM", ["name"], name=LABEL),
            spec("retire", "Delete a VM this server built, with its disks, NetBox record and address; its DNS record is "
                 "disabled. Existing backups are kept. Follow it with build_status", ["name"], "destructive", name=LABEL),
        ]

    def pve(self, site, token=None):
        cfg = self.sites[site]
        token = token or cfg["token_env"]
        if (site, token) not in self.clients:
            value = os.environ.get(token)
            if not value:
                raise Refused(f"{site} has no API token configured")
            if not cfg.get("cert"):
                raise Refused(f"{site} has no pinned certificate configured")
            # Trust exactly the pinned certificate. Its names need not match the address used to reach it.
            verify = ssl.create_default_context(cafile=cfg["cert"])
            verify.check_hostname = False
            verify.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            # A connection that has sat idle may already be closed at the far end, and a write sent down it is
            # neither retried nor known to have arrived. So each call opens its own.
            self.clients[(site, token)] = client(
                cfg["api"], {"Authorization": "PVEAPIToken=" + value, "Connection": "close"}, verify=verify)
        return Api(self.clients[(site, token)], f"Proxmox {site}", ("GET", "POST", "PUT", "DELETE"))

    async def data(self, api, method, path, **options):
        return (await api.request(method, "/api2/json" + path, **options)).get("data")

    async def wait(self, api, upid):
        if not upid:
            return
        node = upid.split(":")[1]
        for _ in range(360):
            status = await self.data(api, "GET", f"/nodes/{node}/tasks/{quote(upid, safe='')}/status")
            if status["status"] == "stopped":
                if status.get("exitstatus") != "OK":
                    raise RuntimeError("Proxmox task failed: " + scrub(status.get("exitstatus"), 300))
                return
            await asyncio.sleep(self.pause)
        raise RuntimeError("Proxmox task is still running; ask again to resume")

    def path(self, name):
        return self.state / f"{name}.json"

    def load(self, name):
        return json.loads(self.path(name).read_text()) if self.path(name).exists() else None

    def save(self, job):
        temporary = self.path(job["name"]).with_suffix(".tmp")
        temporary.write_text(json.dumps(job, indent=1))
        os.replace(temporary, self.path(job["name"]))

    async def readiness(self, site):
        """What stands in the way of a build here, and the guests that exist."""
        cfg, api = self.sites[site], self.pve(site)
        guests = await self.data(api, "GET", "/cluster/resources", params={"type": "vm"})
        node = await self.data(api, "GET", f"/nodes/{cfg['node']}/status")
        memory = node["memory"]
        spare = memory["available"] if "available" in memory else memory["total"] - memory["used"]  # PVE 8
        free = int(spare / 2**20)
        template = next((g for g in guests if g["vmid"] == cfg["template"] and g.get("template")), None)
        reasons = [] if template else [f"template {cfg['template']} is missing"]
        return reasons, guests, free

    async def site_list(self):
        answer = []
        for name, cfg in sorted(self.sites.items()):
            row = {"site": name, "network": cfg["prefix"], "zone": cfg["zone"],
                   "backup": f"pool {cfg['pool']}" if cfg.get("pool") else cfg.get("backup_note", "checked when a VM is built")}
            try:
                reasons, _, free = await self.readiness(name)
                fits = [s for s, (_, mb, _) in SIZES.items() if free >= mb + cfg.get("keep_free_mb", 4096)]
                if not fits:
                    reasons.append(f"only {free} MiB of memory is available on the node")
                row.update({"ready": not reasons, "sizes_that_fit": fits, "problems": reasons})
            except Exception as error:
                row.update({"ready": False, "problems": [scrub(error, 200)]})
            answer.append(row)
        return answer

    async def build(self, request):
        async with self.starting:  # two requests must not pick the same VM number
            return await self.begin(request)

    async def begin(self, request):
        name, site = request["name"], request["site"]
        cfg = self.sites.get(site)
        if not cfg:
            raise Refused("unknown site")
        job = self.load(name)
        if job and job["state"] == "retired":
            job = None
        if job and job["state"].startswith("retire"):
            raise Refused("that VM is being retired; call retire again if it failed")
        if job and job["request"] != request:
            raise Refused("a different build already uses that name; see build_status")
        if name in self.tasks and not self.tasks[name].done():
            return self.report(job)
        if job and job["state"] == "succeeded":
            return self.report(job)
        if not job:
            reasons, guests, free = await self.readiness(site)
            cores, memory, disk = SIZES[request["size"]]
            fqdn = f"{name}.{cfg['zone']}"
            if free < memory + cfg.get("keep_free_mb", 4096):
                reasons.append(f"{free} MiB is available and this size needs {memory} plus headroom")
            if any(g.get("name") in (name, fqdn) for g in guests):
                reasons.append("a guest of that name exists")
            low, high = cfg["vmids"]
            used = {g["vmid"] for g in guests} | {j["vmid"] for j in self.jobs()
                                                   if j["request"]["site"] == site and j["state"] != "retired"}
            vmid = next((i for i in range(low, high + 1) if i not in used), None)
            if vmid is None:
                reasons.append("no VM number is free in the agent range")
            if sum(1 for g in guests if low <= g["vmid"] <= high) >= cfg.get("max_vms", 10):
                reasons.append("the site's limit on agent-built VMs is reached")
            if (await self.netbox.get("/api/virtualization/virtual-machines/", name=fqdn))["count"]:
                reasons.append("NetBox already records that name")
            if reasons:
                raise Refused("cannot build: " + "; ".join(reasons))
            job = {"name": name, "fqdn": fqdn, "request": request, "vmid": vmid, "done": [], "state": "running"}
        job.update({"state": "running", "error": None})
        self.save(job)
        self.tasks[name] = asyncio.create_task(self.work(job))
        return self.report(job)

    def jobs(self):
        return [json.loads(p.read_text()) for p in sorted(self.state.glob("*.json"))]

    def report(self, job):
        answer = {k: job.get(k) for k in ("name", "fqdn", "vmid", "address", "state", "error")}
        answer["site"] = job["request"]["site"]
        answer["finished_steps"] = job["done"]
        answer["next_step"] = next((s for s in STEPS if s not in job["done"]), None)
        if job["state"] in ("running", "retiring") and job["name"] not in self.tasks:
            answer["state"] = "interrupted"
        if job["state"] == "succeeded":
            named = self.sites.get(job["request"]["site"], {}).get("dns") is not False
            answer["login"] = f"ssh user@{job['fqdn'] if named else job['address']}"
            answer["backup"] = job["backup"]
        return answer

    async def work(self, job):
        try:
            for step in STEPS:
                if step not in job["done"]:
                    await getattr(self, "step_" + step)(job, self.sites[job["request"]["site"]])
                    job["done"].append(step)
                    self.save(job)
            job["state"] = "succeeded"
        except Exception as error:
            job.update({"state": "failed", "error": scrub(f"{type(error).__name__}: {error}", 600)})
        self.save(job)

    async def step_address(self, job, cfg):
        got = await self.inventory.allocate({"name": job["fqdn"], "prefix": cfg["prefix"], "apply": True})
        job["address"] = got["address"]

    async def step_inventory(self, job, cfg):
        cores, memory, disk = SIZES[job["request"]["size"]]
        found = await self.netbox.get("/api/virtualization/virtual-machines/", name=job["fqdn"])
        if found["count"]:
            vm = found["results"][0]
        else:
            cluster = (await self.netbox.get("/api/virtualization/clusters/", name=cfg["netbox_cluster"]))["results"][0]
            vm = await self.netbox.request("POST", "/api/virtualization/virtual-machines/", json={
                "name": job["fqdn"], "status": "planned", "cluster": cluster["id"], "vcpus": cores, "memory": memory,
                "disk": disk, "description": job["request"]["purpose"],
                **({"site": cluster["scope"]["id"]} if cluster.get("scope_type") == "dcim.site" else {})})
        cards = await self.netbox.get("/api/virtualization/interfaces/", virtual_machine_id=vm["id"], name="eth0")
        card = cards["results"][0] if cards["count"] else await self.netbox.request(
            "POST", "/api/virtualization/interfaces/", json={"virtual_machine": vm["id"], "name": "eth0"})
        address = (await self.netbox.get("/api/ipam/ip-addresses/", address=job["address"]))["results"][0]
        await self.netbox.request("PATCH", f"/api/ipam/ip-addresses/{address['id']}/", json={
            "assigned_object_type": "virtualization.vminterface", "assigned_object_id": card["id"]})
        await self.netbox.request("PATCH", f"/api/virtualization/virtual-machines/{vm['id']}/",
                                  json={"primary_ip4": address["id"]})
        job["netbox_id"] = vm["id"]

    async def step_clone(self, job, cfg):
        api = self.pve(job["request"]["site"])
        guests = await self.data(api, "GET", "/cluster/resources", params={"type": "vm"})
        there = next((g for g in guests if g["vmid"] == job["vmid"]), None)
        if there:
            if there.get("name") != job["name"]:
                raise RuntimeError(f"VM number {job['vmid']} now belongs to another guest")
            return
        upid = await self.data(api, "POST", f"/nodes/{cfg['node']}/qemu/{cfg['template']}/clone", data={
            "newid": job["vmid"], "name": job["name"], "full": 1, "storage": cfg["storage"],
            **({"pool": cfg["pool"]} if cfg.get("pool") else {})})
        await self.wait(api, upid)

    async def step_configure(self, job, cfg):
        api, base = self.pve(job["request"]["site"]), f"/nodes/{cfg['node']}/qemu/{job['vmid']}"
        cores, memory, disk = SIZES[job["request"]["size"]]
        current = await self.data(api, "GET", base + "/config")
        keys = [k for k in cfg.get("login_keys", []) if k] + [await self.ssh.public_key()]
        length = ipaddress.ip_network(cfg["prefix"]).prefixlen
        network = f"virtio,bridge={cfg['bridge']}" + (f",tag={cfg['vlan']}" if cfg.get("vlan") else "")
        settings = {
            "cores": cores, "sockets": 1, "memory": memory, "balloon": memory, "onboot": 1, "net0": network,
            "ipconfig0": f"ip={job['address']}/{length},gw={cfg['gateway']}", "nameserver": cfg["nameserver"],
            "searchdomain": cfg["zone"], "sshkeys": quote("\n".join(keys) + "\n", safe=""), "ciupgrade": 0,
            "tags": "connect-built", "description": job["request"]["purpose"]}
        if current.get("cicustom"):
            settings["delete"] = "cicustom"  # a template's host snippet could reboot the guest mid-setup
        await self.data(api, "PUT", base + "/config", data=settings)
        size = re.search(r"size=(\d+)G", current.get("virtio0", ""))
        if not size or int(size.group(1)) < disk:
            await self.wait(api, await self.data(api, "PUT", base + "/resize",
                                                 data={"disk": "virtio0", "size": f"{disk}G"}))

    async def step_start(self, job, cfg):
        api, base = self.pve(job["request"]["site"]), f"/nodes/{cfg['node']}/qemu/{job['vmid']}"
        if (await self.data(api, "GET", base + "/status/current"))["status"] != "running":
            await self.wait(api, await self.data(api, "POST", base + "/status/start"))

    async def step_setup(self, job, cfg):
        script = ("set -e\nexport DEBIAN_FRONTEND=noninteractive\ncloud-init status --wait >/dev/null || true\n"
                  f"apt-get update\n{PROFILES[job['request']['profile']]}\nsystemctl start qemu-guest-agent\n")
        code, output = 255, ""
        for _ in range(60):
            code, output = await self.ssh.guest(job["name"], job["address"], "user", "true\n")
            if not code:
                break
            await asyncio.sleep(self.pause)
        if code:
            raise RuntimeError("the guest never accepted SSH: " + scrub(output, 300))
        code, output = await self.ssh.guest(job["name"], job["address"], "user", script)
        if code:
            raise RuntimeError("setting up the guest failed: " + scrub(output[-600:], 600))

    async def step_dns(self, job, cfg):
        if cfg.get("dns") is False:  # the site's zone is not on the managed DNS server
            return
        done = await self.inventory.publish({"name": job["fqdn"], "zone": cfg["zone"], "address": job["address"],
                                             "apply": True})
        if not done.get("verified"):
            raise RuntimeError("the DNS record did not read back")

    async def step_backup(self, job, cfg):
        """Read only: the guest was cloned into the site's pool, so say which backup job takes that pool."""
        api = self.pve(job["request"]["site"])
        pool = cfg.get("pool")
        for entry in await self.data(api, "GET", "/cluster/backup"):
            members = str(entry.get("vmid", "")).split(",")
            if entry.get("enabled", 1) and (entry.get("all") or (pool and entry.get("pool") == pool)
                                            or str(job["vmid"]) in members):
                job["backup"] = (f"covered by backup job {entry['id']} ({entry.get('schedule')}); "
                                 "no backup has run yet")
                return
        job["backup"] = cfg.get("backup_note", "NOT backed up: no enabled backup job covers this guest")

    async def step_finish(self, job, cfg):
        await self.netbox.request("PATCH", f"/api/virtualization/virtual-machines/{job['netbox_id']}/",
                                  json={"status": "active"})

    async def retire(self, name):
        job = self.load(name)
        if not job:
            raise Refused("this server did not build a VM of that name")
        if job["state"] == "retired":
            return self.report(job)
        if name in self.tasks and not self.tasks[name].done():
            raise Refused("that VM is still being worked on; see build_status")
        if name in self.commands and not self.commands[name][0].done():
            raise Refused("a script is still running there; see run_status")
        job.update({"state": "retiring", "error": None})
        self.save(job)
        self.tasks[name] = asyncio.create_task(self.remove(job))
        await asyncio.wait({self.tasks[name]}, timeout=self.grace)
        return self.report(self.load(name))

    async def remove(self, job):
        """Every part is looked up first, so a failed retirement can simply be asked for again."""
        try:
            cfg = self.sites[job["request"]["site"]]
            api = self.pve(job["request"]["site"])
            guests = await self.data(api, "GET", "/cluster/resources", params={"type": "vm"})
            there = next((g for g in guests if g["vmid"] == job["vmid"]), None)
            if there:
                base = f"/nodes/{cfg['node']}/qemu/{job['vmid']}"
                current = await self.data(api, "GET", base + "/config")
                tags = re.split(r"[;, ]+", current.get("tags", ""))
                untouched = "clone" in job["done"] and "configure" not in job["done"]  # not tagged yet
                if there.get("name") != job["name"] or current.get("template") or not ("connect-built" in tags or untouched):
                    raise RuntimeError(f"VM {job['vmid']} is not the guest this server built; nothing was deleted")
                if (await self.data(api, "GET", base + "/status/current"))["status"] != "stopped":
                    await self.wait(api, await self.data(api, "POST", base + "/status/stop"))
                await self.wait(api, await self.data(api, "DELETE", base, params={"purge": 1}))
            if "dns" in job["done"] and cfg.get("dns") is not False:
                await self.inventory.set_state({"name": job["fqdn"], "zone": cfg["zone"], "enabled": False, "apply": True})
            found = await self.netbox.get("/api/virtualization/virtual-machines/", name=job["fqdn"])
            for vm in found["results"]:
                await self.netbox.request("DELETE", f"/api/virtualization/virtual-machines/{vm['id']}/")
            if job.get("address"):
                held = await self.netbox.get("/api/ipam/ip-addresses/", address=job["address"])
                for entry in held["results"]:
                    if (entry.get("dns_name") or "").lower() == job["fqdn"]:
                        await self.netbox.request("DELETE", f"/api/ipam/ip-addresses/{entry['id']}/")
            (self.state / f"{job['name']}.hosts").unlink(missing_ok=True)
            self.commands.pop(job["name"], None)
            job["state"] = "retired"
        except Exception as error:
            job.update({"state": "retire_failed", "error": scrub(f"{type(error).__name__}: {error}", 600)})
        self.save(job)

    async def execute(self, args):
        name = args["name"]
        job = self.load(name)
        if not job or job["state"] != "succeeded":
            raise Refused("commands run only in a VM this server finished building")
        if name in self.commands and not self.commands[name][0].done():
            raise Refused("a script is still running there; see run_status")
        api = self.pve(job["request"]["site"])
        guests = await self.data(api, "GET", "/cluster/resources", params={"type": "vm"})
        if not any(g["vmid"] == job["vmid"] and g.get("name") == name for g in guests):
            raise Refused("that VM no longer exists as built")
        task = asyncio.create_task(self.ssh.guest(name, job["address"], "user", args["script"] + "\n",
                                                  timeout=args.get("timeout", 600)))
        self.commands[name] = (task, args["script"])
        await asyncio.wait({task}, timeout=self.grace)
        return self.outcome(name)

    def outcome(self, name):
        if name not in self.commands:
            raise Refused("no script has been run there since this server started")
        task, script = self.commands[name]
        answer = {"name": name, "script": script[:2000]}
        if not task.done():
            return {**answer, "state": "running"}
        code, output = task.result()
        return {**answer, "state": "succeeded" if code == 0 else "failed", "exit_code": code, "output": scrub(output)}

    async def run(self, name, args):
        if name == "sites":
            return await self.site_list()
        if name == "build":
            return await self.build(args)
        if name == "build_status":
            if args.get("name"):
                job = self.load(args["name"])
                if not job:
                    raise Refused("no build of that name")
                return self.report(job)
            return [self.report(job) for job in self.jobs()]
        if name == "retire":
            return await self.retire(args["name"])
        if name == "run":
            return await self.execute(args)
        if name == "run_status":
            return self.outcome(args["name"])
        raise Refused("unknown tool")


if __name__ == "__main__":
    env = os.environ
    serve(Vms(catalogue(env, "VMS_SITES"), client(env["NETBOX_URL"], {"Authorization": "Token " + env["NETBOX_TOKEN"]}),
              client(env["DNS_URL"]), env["DNS_TOKEN"], env["VMS_STATE"]), 8017)
