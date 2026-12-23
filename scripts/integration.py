#!/usr/bin/env python3
"""Each provider against the real service, through the gateway. Disposable containers only.

    python scripts/integration.py monitoring|services|home|dns|jenkins|nextcloud

Needs Docker. Run in CI; it creates and removes containers whose names start with "it-".
Every password and token is generated for the run and dies with the container.
"""
import asyncio
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path

import httpx

from coldaisle_connect.config import Config
from coldaisle_connect.gateway import Gateway, result_data
from coldaisle_connect.operator import inspect_backend
from coldaisle_connect.profiles import propose

SCOPES = ["connect.read", "connect.write", "connect.destructive"]
AUTH = {"issuer": "https://identity.example.invalid", "jwks_url": "https://identity.example.invalid/keys",
        "audience": "a", "resource_url": "https://mcp.example.invalid/mcp", "subjects": ["ci"]}
PORT = 8100
PLANTED = "-".join(("not", "a", "real", "value"))  # must never come back in a log


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout.strip()


def run(name, *args):
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    docker("run", "-d", "--name", name, *args)


def until(check, seconds=240, label="service"):
    deadline = time.monotonic() + seconds
    while True:
        try:
            value = check()
            if value:
                return value
        except Exception:
            pass
        if time.monotonic() > deadline:
            raise SystemExit(f"{label} was not ready in {seconds}s")
        time.sleep(2)


@asynccontextmanager
async def provider(module, env):
    process = subprocess.Popen([sys.executable, "-m", module], env={**os.environ, **env, "MCP_PORT": str(PORT)})
    try:
        backend = {"namespace": "it", "url": f"http://127.0.0.1:{PORT}/mcp", "tools": {}}
        config = {"auth": AUTH, "writes_enabled": True, "destructive_enabled": True, "ledger_path": ":memory:",
                  "timeout_seconds": 90, "write_wait_seconds": 60, "backends": [backend]}
        for attempt in range(60):
            try:
                observed = await inspect_backend(Config.model_validate(config).backends[0])
                break
            except Exception:
                if attempt == 59 or process.poll() is not None:
                    raise
                await asyncio.sleep(1)
        backend["tools"] = propose("generic", observed, everything=True)["tools"]
        gateway = Gateway(Config.model_validate(config))

        async def call(name, args=None, expect_error=False):
            args = args or {}
            rule = gateway.routes[f"it__{name}"][2]
            if rule.risk != "read" and rule.confirmation == "plan":
                plan = await gateway.call("connect__plan", {"tool": f"it__{name}", "arguments": args}, SCOPES, "ci")
                result = await gateway.apply(plan["operation_id"], f"it__{name}", args, SCOPES, "ci")
            else:
                result = await gateway.call(f"it__{name}", args, SCOPES, "ci")
            text = " ".join(block.text for block in result.content)
            assert result.isError == expect_error, f"{name}: {text[:600]}"
            print(f"  ok {name}" + (" (refused)" if expect_error else ""))
            if result.isError:
                return text
            data = result_data(result)
            if "operation" in data:
                data = data["result"]
            data = data.get("reply", data)
            return data.get("data", data)

        try:
            yield call
        finally:
            await gateway.shutdown()
    finally:
        process.terminate()
        process.wait(10)


async def monitoring(tmp):
    (tmp / "rules.yml").write_text("groups:\n- name: it\n  rules:\n  - alert: TargetDown\n    expr: up == 0\n"
                                   "    labels: {service: web}\n")
    (tmp / "prometheus.yml").write_text(
        "global: {scrape_interval: 2s, evaluation_interval: 2s}\nrule_files: [rules.yml]\n"
        "alerting: {alertmanagers: [{static_configs: [{targets: ['127.0.0.1:9093']}]}]}\n"
        "scrape_configs:\n- job_name: self\n  static_configs: [{targets: ['127.0.0.1:9090']}]\n"
        "- job_name: broken\n  static_configs: [{targets: ['127.0.0.1:1']}]\n")
    os.chmod(tmp, 0o755)
    run("it-am", "--network", "host", "prom/alertmanager")
    run("it-prom", "--network", "host", "-v", f"{tmp}:/etc/prometheus:ro", "prom/prometheus")
    until(lambda: httpx.get("http://127.0.0.1:9093/api/v2/alerts").json(), label="alert")
    env = {"PROMETHEUS_URL": "http://127.0.0.1:9090", "ALERTMANAGER_URL": "http://127.0.0.1:9093"}
    async with provider("coldaisle_connect.providers.monitoring", env) as call:
        assert (await call("query", {"query": "up"}))["state"] == "data"
        assert (await call("query", {"query": "no_such_metric"}))["state"] == "no_data"
        assert (await call("query_range", {"query": "up", "minutes": 5}))["series"]
        assert {t["health"] for t in await call("targets")} == {"up", "down"}
        assert (await call("incidents"))[0]["subject"] == "web"
        made = await call("create_silence", {"matchers": [{"name": "alertname", "value": "TargetDown"}],
                                             "minutes": 5, "reason": "integration"})
        assert [s["id"] for s in await call("silences")] == [made["id"]]
        await call("expire_silence", {"id": made["id"]})
        assert await call("silences") == []


async def services(tmp):
    run("it-game", "--health-cmd", "true", "--health-interval", "1s", "alpine", "sh", "-c",
        f"echo started password={PLANTED}; exec sleep 600")
    catalogue = tmp / "services.json"
    catalogue.write_text(json.dumps({"services": {"game": {"container": "it-game", "actions": ["start", "stop", "restart"],
                                                          "commands": {"backup": ["/bin/echo", "saved"]}}}}))
    async with provider("coldaisle_connect.providers.services", {"SERVICES_CATALOGUE": str(catalogue)}) as call:
        until(lambda: docker("inspect", "-f", "{{.State.Health.Status}}", "it-game") == "healthy", 60)
        assert (await call("list_services"))[0]["health"] == "healthy"
        log = (await call("service_logs", {"service": "game"}))["log"]
        assert "started" in log and PLANTED not in log
        assert (await call("run_chore", {"service": "game", "chore": "backup"}))["ok"]
        assert (await call("restart_service", {"service": "game"}))["ok"]
        assert (await call("stop_service", {"service": "game"}))["state"] == "exited"
        assert (await call("start_service", {"service": "game"}))["ok"]


async def home(tmp):
    (tmp / "configuration.yaml").write_text("default_config:\ninput_boolean:\n  connect_test:\n    name: Connect test\n"
                                            "  other:\n    name: Not listed\n")
    os.chmod(tmp, 0o777)
    run("it-ha", "--network", "host", "-v", f"{tmp}:/config", "ghcr.io/home-assistant/home-assistant:stable")
    base = "http://127.0.0.1:8123"
    until(lambda: httpx.get(base + "/api/onboarding").status_code == 200, 400, "Home Assistant")
    password = secrets.token_hex(12)
    code = httpx.post(base + "/api/onboarding/users", timeout=60, json={
        "client_id": base + "/", "name": "CI", "username": "ci", "password": password, "language": "en"}).json()["auth_code"]
    token = httpx.post(base + "/auth/token", data={"grant_type": "authorization_code", "code": code,
                                                   "client_id": base + "/"}).json()["access_token"]
    catalogue = tmp.parent / f"{tmp.name}.json"
    catalogue.write_text(json.dumps({"read": ["sensor.*"], "control": ["input_boolean.connect_test"]}))
    until(lambda: httpx.get(base + "/api/states/input_boolean.connect_test",
                            headers={"Authorization": "Bearer " + token}).status_code == 200, 120)
    env = {"HA_URL": base, "HA_TOKEN": token, "HOME_CATALOGUE": str(catalogue)}
    async with provider("coldaisle_connect.providers.home", env) as call:
        assert any(e["entity"] == "input_boolean.connect_test" for e in await call("list_entities"))
        assert (await call("turn_on", {"entity": "input_boolean.connect_test"}))["verified"]
        assert (await call("turn_off", {"entity": "input_boolean.connect_test"}))["verified"]
        assert await call("history", {"entity": "input_boolean.connect_test", "hours": 1})
        await call("entity_state", {"entity": "input_boolean.other"}, expect_error=True)


async def dns(tmp):
    import uvicorn
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    password = secrets.token_hex(12)
    run("it-dns", "--network", "host", "-e", f"DNS_SERVER_ADMIN_PASSWORD={password}", "technitium/dns-server")
    base = "http://127.0.0.1:5380"
    token = until(lambda: httpx.get(base + "/api/user/createToken", params={
        "user": "admin", "pass": password, "tokenName": "ci"}).json().get("token"))

    def api(path, **params):
        reply = httpx.get(base + path, params={"token": token, **params}).json()
        assert reply["status"] == "ok", reply.get("errorMessage")

    api("/api/zones/create", zone="lab.example", type="Primary")
    api("/api/zones/records/add", zone="lab.example", domain="www.lab.example", type="A", ipAddress="192.0.2.10")

    async def addresses(request):  # NetBox stands in as data; the DNS server is real.
        return JSONResponse({"next": None, "results": [
            {"address": "192.0.2.11/24", "dns_name": "www.lab.example", "status": {"value": "active"}}]})

    netbox = uvicorn.Server(uvicorn.Config(Starlette(routes=[Route("/api/ipam/ip-addresses/", addresses)]),
                                           port=8200, log_level="error"))
    task = asyncio.create_task(netbox.serve())
    env = {"NETBOX_URL": "http://127.0.0.1:8200", "NETBOX_TOKEN": "unused", "DNS_URL": base, "DNS_TOKEN": token,
           "DNS_ZONES": "lab.example", "IPAM_PREFIXES": "192.0.2.0/24"}
    async with provider("coldaisle_connect.providers.inventory", env) as call:
        assert (await call("reconcile", {"zone": "lab.example"}))["conflicts"][0]["name"] == "www.lab.example"
        record = {"name": "svc.lab.example", "zone": "lab.example", "address": "192.0.2.20"}
        assert not (await call("publish_record", record))["applied"]
        assert (await call("publish_record", {**record, "apply": True}))["verified"]
        assert (await call("publish_record", {**record, "address": "192.0.2.21", "apply": True}))["verified"]
        retire = {"name": "svc.lab.example", "zone": "lab.example", "apply": True}
        assert (await call("set_record_state", {**retire, "enabled": False}))["verified"]
        assert (await call("set_record_state", {**retire, "enabled": True}))["verified"]
        await call("publish_record", {**record, "name": "www.lab.example", "apply": True}, expect_error=True)
        assert (await call("lookup", {"query": "www.lab.example"}))["netbox"]
    netbox.should_exit = True
    await task


GROOVY = '''
import jenkins.model.Jenkins
import hudson.model.*
import hudson.security.*
import jenkins.security.ApiTokenProperty
def j = Jenkins.get()
def realm = new HudsonPrivateSecurityRealm(false)
realm.createAccount("ci", UUID.randomUUID().toString())
j.setSecurityRealm(realm)
def strategy = new FullControlOnceLoggedInAuthorizationStrategy()
strategy.setAllowAnonymousRead(false)
j.setAuthorizationStrategy(strategy)
def job = j.createProject(FreeStyleProject, "echo")
job.addProperty(new ParametersDefinitionProperty(new StringParameterDefinition("ENV", "lab")))
job.buildersList.add(new hudson.tasks.Shell('echo "token=PLANTED running in $ENV"'))
def user = User.getById("ci", true)
def made = user.getProperty(ApiTokenProperty).tokenStore.generateNewToken("ci")
user.save()
new File("/var/jenkins_home/ci.token").text = made.plainValue
j.save()
'''


async def jenkins(tmp):
    (tmp / "init.groovy.d").mkdir()
    (tmp / "init.groovy.d" / "ci.groovy").write_text(GROOVY.replace("PLANTED", PLANTED))
    subprocess.run(["chmod", "-R", "777", str(tmp)], check=True)
    run("it-jenkins", "--network", "host", "-e", "JAVA_OPTS=-Djenkins.install.runSetupWizard=false",
        "-v", f"{tmp}:/var/jenkins_home", "jenkins/jenkins:lts")
    token = until(lambda: docker("exec", "it-jenkins", "cat", "/var/jenkins_home/ci.token"), 400, "Jenkins")
    until(lambda: httpx.get("http://127.0.0.1:8080/job/echo/api/json", auth=("ci", token)).status_code == 200)
    catalogue = tmp.parent / f"{tmp.name}.json"
    catalogue.write_text(json.dumps({"jobs": {"echo": {"kind": "jenkins", "job": "echo", "parameters": {"ENV": ["lab"]}}}}))
    env = {"CI_CATALOGUE": str(catalogue), "JENKINS_URL": "http://127.0.0.1:8080", "JENKINS_USER": "ci",
           "JENKINS_TOKEN": token}
    async with provider("coldaisle_connect.providers.ci", env) as call:
        args = {"job": "echo", "request_id": "one", "parameters": {"ENV": "lab"}}
        assert (await call("trigger", args))["state"] == "queued"
        assert (await call("trigger", args))["repeated"]
        await call("trigger", {**args, "request_id": "two", "parameters": {"ENV": "prod"}}, expect_error=True)
        runs = []
        for _ in range(60):
            runs = await call("job_runs", {"job": "echo"})
            if runs and runs[0].get("result"):
                break
            await asyncio.sleep(2)
        assert len(runs) == 1 and runs[0]["result"] == "SUCCESS", runs
        assert (await call("run_status", {"job": "echo", "run": 1}))["result"] == "SUCCESS"
        log = (await call("run_log", {"job": "echo", "run": 1}))["log"]
        assert "running in lab" in log and PLANTED not in log


async def nextcloud(tmp):
    password, token = secrets.token_hex(16), secrets.token_hex(16)
    run("it-nc", "-p", "8088:80", "-e", "SQLITE_DATABASE=nc", "-e", "NEXTCLOUD_ADMIN_USER=admin",
        "-e", f"NEXTCLOUD_ADMIN_PASSWORD={password}", "-e", "NEXTCLOUD_TRUSTED_DOMAINS=127.0.0.1", "nextcloud:apache")
    until(lambda: httpx.get("http://127.0.0.1:8088/status.php").json().get("installed"), 400, "Nextcloud")
    docker("exec", "-u", "www-data", "it-nc", "php", "occ", "config:app:set", "serverinfo", "token", "--value", token)
    stored = docker("exec", "-u", "www-data", "it-nc", "php", "occ", "config:app:get", "serverinfo", "token")
    info = "http://127.0.0.1:8088/ocs/v2.php/apps/serverinfo/api/v1/info?format=json"
    probe = httpx.get(info, headers={"NC-Token": token, "OCS-APIRequest": "true"}, timeout=60)
    version = docker("exec", "-u", "www-data", "it-nc", "php", "occ", "status", "--output=json")
    print("token stored as set:", stored == token, "| direct request:", probe.status_code, "|", version)
    if probe.status_code != 200:
        print(docker("exec", "it-nc", "sh", "-c", "grep -n -B4 -A14 'function checkAuthorized' apps/serverinfo/lib/Controller/ApiController.php"))
    env = {"NEXTCLOUD_URL": "http://127.0.0.1:8088", "NEXTCLOUD_TOKEN": token}
    async with provider("coldaisle_connect.providers.storage", env) as call:
        health = await call("sync_health")
        assert health["version"] and health["free_bytes"], health


SERVICES = {f.__name__: f for f in (monitoring, services, home, dns, jenkins, nextcloud)}

if __name__ == "__main__":
    chosen = SERVICES[sys.argv[1]]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        asyncio.run(chosen(Path(folder)))
    print(f"{sys.argv[1]}: passed")
