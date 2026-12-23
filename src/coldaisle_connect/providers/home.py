"""Home Assistant with an explicit entity list. There is no general service call.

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


class Home:
    def __init__(self, ha, read, control, verify_tries=10):
        self.ha = Api(ha, "Home Assistant", ("GET", "POST"))
        self.read, self.control, self.tries = list(read), list(control), verify_tries

    def tools(self):
        entity = {"type": "string", "pattern": r"^[a-z_]+\.[a-z0-9_]+$"}
        control = {"enum": sorted(self.control)}
        return [
            spec("list_entities", "Listed entities with their state and whether they can be switched"),
            spec("entity_state", "One listed entity", ["entity"], entity=entity),
            spec("history", "State changes of one listed entity", ["entity", "hours"], entity=entity,
                 hours={"type": "integer", "minimum": 1, "maximum": 168}),
            spec("turn_on", "Switch on a listed light, switch or fan", ["entity"], "write", entity=control),
            spec("turn_off", "Switch off a listed light, switch or fan", ["entity"], "write", entity=control),
        ]

    def readable(self, entity):
        return (entity.split(".")[0] not in SENSITIVE
                and any(fnmatchcase(entity, p) for p in self.read + self.control))

    async def state(self, entity):
        if not self.readable(entity):
            raise Refused("that entity is not listed")
        found = await self.ha.get(f"/api/states/{entity}")
        attributes = found.get("attributes", {})
        if attributes.get("device_class") in UNSAFE_CLASSES and entity.split(".")[0] in CONTROLLABLE:
            raise Refused("that device class is not permitted")
        return {"entity": entity, "name": attributes.get("friendly_name"), "state": found.get("state"),
                "available": found.get("state") not in {"unavailable", "unknown", None},
                "unit": attributes.get("unit_of_measurement"), "device_class": attributes.get("device_class"),
                "changed": found.get("last_changed"),
                "controllable": entity in self.control and entity.split(".")[0] in CONTROLLABLE}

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
               names.get("control", [])), 8014)
