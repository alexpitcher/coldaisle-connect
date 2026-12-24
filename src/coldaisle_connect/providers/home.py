"""Home Assistant: an explicit entity list by default, or full control when the operator asks for it.

With {"everything": true} in the catalogue, every entity can be read, any service called, and automations,
scripts and scenes read, saved and deleted. Restarts, updates, add-ons and data purges stay behind the
destructive scope. Without it, only the listed entities exist and there is no general service call.

Settings: HA_URL, HA_TOKEN, HOME_CATALOGUE (JSON), MCP_PORT (8014).
Catalogue: {"read": ["sensor.office_temperature", "light.*"], "control": ["light.desk"]}
"""
import os
import time
from fnmatch import fnmatchcase

from .base import Api, catalogue, client, serve, spec
from ..refused import Refused

CONTROLLABLE = {"light", "switch", "input_boolean", "fan"}
# Never reachable, whatever the catalogue says.
SENSITIVE = {"alarm_control_panel", "camera", "lock", "person", "device_tracker", "siren", "valve", "water_heater",
             "lawn_mower", "vacuum", "button", "script", "automation", "scene"}
UNSAFE_CLASSES = {"door", "garage", "garage_door", "gate", "gas", "smoke", "carbon_monoxide", "safety", "lock", "window"}


# Services that restart, stop, reinstall, run host commands or throw data away.
SYSTEM_DOMAINS = {"hassio", "shell_command", "python_script", "backup"}
SYSTEM_SERVICES = {"homeassistant.restart", "homeassistant.stop", "recorder.purge", "recorder.purge_entities",
                   "recorder.disable", "update.install"}
CONFIG_KINDS = ["automation", "script", "scene"]
# Attributes that carry an access token rather than information.
HIDDEN = {"access_token", "entity_picture", "token"}


def system(domain, service):
    return domain in SYSTEM_DOMAINS or f"{domain}.{service}" in SYSTEM_SERVICES


class Home:
    def __init__(self, ha, read, control, verify_tries=10, everything=False):
        self.everything = bool(everything)
        self.ha = Api(ha, "Home Assistant", ("GET", "POST", "DELETE") if self.everything else ("GET", "POST"))
        self.read, self.control, self.tries = list(read), list(control), verify_tries

    def tools(self):
        entity = {"type": "string", "pattern": r"^[a-z_]+\.[a-z0-9_]+$"}
        control = entity if self.everything else {"enum": sorted(self.control)}
        return [*self.full_tools(), 
            spec("list_entities", "Listed entities with their state and whether they can be switched"),
            spec("entity_state", "One listed entity", ["entity"], entity=entity),
            spec("history", "State changes of one listed entity", ["entity", "hours"], entity=entity,
                 hours={"type": "integer", "minimum": 1, "maximum": 168}),
            spec("turn_on", "Switch on a listed light, switch or fan", ["entity"], "write", entity=control),
            spec("turn_off", "Switch off a listed light, switch or fan", ["entity"], "write", entity=control),
        ]

    def full_tools(self):
        if not self.everything:
            return []
        word = {"type": "string", "pattern": "^[a-z0-9_]{1,64}$"}
        data = {"type": "object", "description": "Service data, such as entity_id, percentage or brightness_pct"}
        kind = {"enum": CONFIG_KINDS}
        key = {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$",
               "description": "The automation's or scene's id attribute, or the script's object ID"}
        return [
            spec("list_services", "Services that can be called; give a domain to see their fields", domain=word),
            spec("call_service", "Call any Home Assistant service, for example fan.set_percentage. Restarts, updates, "
                 "add-ons and purges use system_service", ["domain", "service"], "write",
                 domain=word, service=word, data=data),
            spec("system_service", "Restart, stop, update, add-on, host command or purge services", ["domain", "service"],
                 "destructive", domain=word, service=word, data=data),
            spec("get_config", "The definition of one automation, script or scene", ["kind", "key"], kind=kind, key=key),
            spec("save_config", "Create or replace an automation, script or scene, then read it back",
                 ["kind", "key", "config"], "write", kind=kind, key=key, config={"type": "object"}),
            spec("delete_config", "Delete an automation, script or scene", ["kind", "key"], "destructive", kind=kind, key=key),
        ]

    async def service(self, domain, service, data):
        changed = await self.ha.request("POST", f"/api/services/{domain}/{service}", json=data or {})
        return {"called": f"{domain}.{service}", "changed": [
            {"entity": c.get("entity_id"), "state": c.get("state")} for c in (changed if isinstance(changed, list) else [])][:100]}

    def readable(self, entity):
        return self.everything or (entity.split(".")[0] not in SENSITIVE
                and any(fnmatchcase(entity, p) for p in self.read + self.control))

    async def state(self, entity):
        if not self.readable(entity):
            raise Refused("that entity is not listed")
        found = await self.ha.get(f"/api/states/{entity}")
        attributes = found.get("attributes", {})
        if not self.everything and attributes.get("device_class") in UNSAFE_CLASSES and entity.split(".")[0] in CONTROLLABLE:
            raise Refused("that device class is not permitted")
        extra = {"attributes": {k: v for k, v in attributes.items() if k not in HIDDEN}} if self.everything else {}
        return {**extra, "entity": entity, "name": attributes.get("friendly_name"), "state": found.get("state"),
                "available": found.get("state") not in {"unavailable", "unknown", None},
                "unit": attributes.get("unit_of_measurement"), "device_class": attributes.get("device_class"),
                "changed": found.get("last_changed"),
                "controllable": self.everything or (entity in self.control and entity.split(".")[0] in CONTROLLABLE)}

    async def run(self, name, args):
        if name == "list_entities":
            out = []
            for item in await self.ha.get("/api/states"):
                if self.readable(item["entity_id"]):
                    try:
                        out.append(await self.state(item["entity_id"]))
                    except ValueError:
                        continue
            return out
        if name == "list_services":
            found = await self.ha.get("/api/services")
            if args.get("domain"):
                return [d for d in found if d["domain"] == args["domain"]]
            return {d["domain"]: sorted(d["services"]) for d in found}
        if name in {"call_service", "system_service"}:
            if system(args["domain"], args["service"]) != (name == "system_service"):
                raise Refused("use system_service for this one" if name == "call_service"
                              else "that is an ordinary service; use call_service")
            return await self.service(args["domain"], args["service"], args.get("data"))
        if name in {"get_config", "save_config", "delete_config"}:
            path = f"/api/config/{args['kind']}/config/{args['key']}"
            if name == "get_config":
                return await self.ha.get(path)
            if name == "delete_config":
                await self.ha.request("DELETE", path)
                return {"deleted": args["key"]}
            await self.ha.request("POST", path, json=args["config"])
            saved = await self.ha.get(path)
            return {"saved": saved, "verified": all(saved.get(k) == v for k, v in args["config"].items() if k != "id")}
        entity = args["entity"]
        if name == "entity_state":
            return await self.state(entity)
        if name == "history":
            await self.state(entity)
            since = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - args["hours"] * 3600))
            found = await self.ha.get(f"/api/history/period/{since}", filter_entity_id=entity, minimal_response="true")
            return [{"state": p.get("state"), "changed": p.get("last_changed")} for p in (found[0] if found else [])][-500:]
        before = await self.state(entity)
        if not before["controllable"]:
            raise Refused("that entity may not be switched")
        if not before["available"]:
            raise Refused("the entity is unavailable; nothing was sent")
        domain, wanted = entity.split(".")[0], name.removeprefix("turn_")
        await self.ha.request("POST", f"/api/services/{domain}/{name}", json={"entity_id": entity})
        after = before
        for _ in range(self.tries):
            after = await self.state(entity)
            if after["state"] == wanted:
                break
        return {"entity": entity, "before": before["state"], "after": after["state"], "verified": after["state"] == wanted}


if __name__ == "__main__":
    env = os.environ
    names = catalogue(env, "HOME_CATALOGUE")
    serve(Home(client(env["HA_URL"], {"Authorization": "Bearer " + env["HA_TOKEN"]}), names.get("read", []),
               names.get("control", []), everything=names.get("everything", False)), 8014)
