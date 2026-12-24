"""NetBox addresses against DNS records: lookups, disagreements and safe service publication.

NetBox stays the authority for addresses; the one write to it takes the next free address in a listed
prefix. DNS (Technitium) records can be added,
changed or disabled, never deleted, only in listed zones and only for addresses inside listed
prefixes. A record this provider did not create is not changed.

Settings: NETBOX_URL, NETBOX_TOKEN, DNS_URL, DNS_TOKEN, DNS_ZONES, IPAM_PREFIXES (comma separated),
IPAM_RANGES (optional first addresses of the ranges to allocate from),
MCP_PORT (8012).
"""
import ipaddress
import os
import re

from .base import Api, client, serve, spec
from ..refused import Refused

OWNER = "managed-by:connect"
HOST = {"type": "string", "pattern": r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"}
ADDRESS = {"type": "string", "pattern": r"^[0-9a-fA-F:.]{2,45}$"}


# Inventory data only. Accounts, permissions, scripts and webhooks are not reachable from here.
OBJECT_TYPE = (r"^((dcim|ipam|virtualization|tenancy|circuits|wireless|vpn)/[a-z0-9-]+|"
               r"extras/(tags|custom-fields|custom-field-choice-sets|journal-entries|config-contexts|image-attachments))$")


class Inventory:
    def __init__(self, netbox, dns, dns_token, zones, prefixes, ranges=(), everything=False):
        self.everything = bool(everything)
        self.netbox, self.dns = Api(netbox, "NetBox", ("GET", "POST", "PATCH", "DELETE")), Api(dns, "DNS", ("GET", "POST"))
        self.token = dns_token
        self.zones = [z.strip(".").lower() for z in zones]
        self.prefixes = [ipaddress.ip_network(p) for p in prefixes]
        # First addresses of the IP ranges to allocate from, where a plan hands out addresses by range.
        self.ranges = [ipaddress.ip_address(r.strip()) for r in ranges if r.strip()]

    def tools(self):
        zone = HOST if self.everything else {"enum": self.zones}
        apply = {"type": "boolean", "description": "Default false: only show what would change"}
        kind = {"type": "string", "pattern": OBJECT_TYPE, "description": "NetBox API path, for example dcim/devices or ipam/ip-addresses"}
        number = {"type": "integer", "minimum": 1}
        data = {"type": "object", "description": "Fields as the NetBox REST API takes them"}
        extra = []
        if self.everything:
            record = {"type": "object", "description": "Record fields as the DNS server takes them, for example "
                      "ipAddress, cname, ptrName, text, ttl, and newIpAddress or newText when changing"}
            rtype = {"enum": ["A", "AAAA", "CNAME", "PTR", "TXT", "MX", "SRV", "NS", "CAA"]}
            extra = [
                spec("dns_zones", "Every DNS zone on the server"),
                spec("dns_records", "Every record in a zone", ["zone"], zone=HOST),
                spec("dns_add_record", "Add a record", ["zone", "name", "type", "data"], "write",
                     zone=HOST, name=HOST, type=rtype, data=record),
                spec("dns_update_record", "Change a record; data names the current and new values",
                     ["zone", "name", "type", "data"], "write", zone=HOST, name=HOST, type=rtype, data=record),
                spec("dns_delete_record", "Delete a record", ["zone", "name", "type", "data"], "destructive",
                     zone=HOST, name=HOST, type=rtype, data=record),
                spec("dns_create_zone", "Create a primary zone", ["zone"], "write", zone=HOST),
                spec("dns_delete_zone", "Delete a zone and every record in it", ["zone"], "destructive", zone=HOST),
            ]
        return [
            *extra,
            spec("netbox_object", "One NetBox object as it is now", ["object_type", "id"], object_type=kind, id=number),
            spec("netbox_create", "Create a NetBox object", ["object_type", "data"], "write", object_type=kind, data=data),
            spec("netbox_update", "Change fields of a NetBox object", ["object_type", "id", "data"], "write",
                 object_type=kind, id=number, data=data),
            spec("netbox_delete", "Delete a NetBox object; returns what it held", ["object_type", "id"], "destructive",
                 object_type=kind, id=number),

            spec("lookup", "What NetBox and DNS each say about a name or address", ["query"],
                 query={"type": "string", "minLength": 2, "maxLength": 253}),
            spec("reconcile", "Disagreements between a DNS zone and NetBox: missing, conflicting, duplicate and stale",
                 ["zone"], zone=zone),
            spec("dependencies", "Records that point at a name or address, to check before changing it", ["target", "zone"],
                 target={"type": "string", "minLength": 2, "maxLength": 253}, zone=zone),
            spec("allocate_address", "Take the next free address in a listed prefix for a name, recorded in NetBox",
                 ["prefix", "name"], "write", name=HOST, apply=apply,
                 prefix={"type": "string", "maxLength": 49} if self.everything
                 else {"enum": [str(p) for p in self.prefixes]}),
            spec("publish_record", "Add or repoint an address record for a service", ["name", "zone", "address"], "write",
                 name=HOST, zone=zone, address=ADDRESS, apply=apply),
            spec("set_record_state", "Retire (disable) or restore a record this provider created", ["name", "zone", "enabled"],
                 "write", name=HOST, zone=zone, enabled={"type": "boolean"}, apply=apply),
        ]

    async def addresses(self):
        found, offset = [], 0
        while offset < 5000:
            page = await self.netbox.get("/api/ipam/ip-addresses/", limit=500, offset=offset)
            found += [{"address": a["address"].split("/")[0], "dns_name": (a.get("dns_name") or "").lower().strip("."),
                       "status": a.get("status", {}).get("value"), "description": a.get("description") or None}
                      for a in page["results"]]
            offset += 500
            if not page.get("next"):
                break
        return found

    async def records(self, zone):
        reply = await self.dns.get("/api/zones/records/get", token=self.token, domain=zone, zone=zone, listZone="true")
        if reply.get("status") != "ok":
            raise RuntimeError(f"DNS {reply.get('status')}: {reply.get('errorMessage')}")
        out = []
        for record in reply["response"]["records"]:
            data = record.get("rData", {})
            value = data.get("ipAddress") or data.get("cname") or data.get("ptrName")
            if value:
                out.append({"name": record["name"].lower().strip("."), "type": record["type"],
                            "value": value.lower().strip("."), "enabled": not record.get("disabled", False),
                            "ttl": record.get("ttl"), "owned": OWNER in (record.get("comments") or "")})
        return out

    async def change(self, path, params):
        reply = await self.dns.request("POST", path, data={"token": self.token, **params})
        if reply.get("status") != "ok":
            raise RuntimeError(f"DNS {reply.get('status')}: {reply.get('errorMessage')}")

    def inside(self, name, zone):
        if (not self.everything and zone not in self.zones) or not (name == zone or name.endswith("." + zone)):
            raise Refused("that name is outside the permitted zones")

    async def reconcile(self, zone):
        records = [r for r in await self.records(zone) if r["type"] in {"A", "AAAA"} and r["enabled"]]
        addresses = await self.addresses()
        by_name, by_address = {}, {}
        for a in addresses:
            by_address.setdefault(a["address"], []).append(a)
            if a["dns_name"]:
                by_name.setdefault(a["dns_name"], []).append(a)
        conflicts, missing, stale = [], [], []
        for r in records:
            known = by_name.get(r["name"])
            if known and r["value"] not in {a["address"] for a in known}:
                conflicts.append({"name": r["name"], "dns": r["value"], "netbox": sorted(a["address"] for a in known)})
            elif r["value"] not in by_address:
                missing.append({"name": r["name"], "address": r["value"], "absent_from": "netbox"})
            elif all(a["status"] == "deprecated" for a in by_address[r["value"]]):
                stale.append({"name": r["name"], "address": r["value"], "reason": "NetBox marks the address deprecated"})
        published = {r["name"] for r in records}
        missing += [{"name": a["dns_name"], "address": a["address"], "absent_from": "dns"} for a in addresses
                    if a["status"] == "active" and (a["dns_name"] == zone or a["dns_name"].endswith("." + zone))
                    and a["dns_name"] not in published]
        duplicates = [{"address": k, "netbox_entries": len(v)} for k, v in by_address.items() if len(v) > 1]
        return {"zone": zone, "conflicts": conflicts, "missing": missing, "stale": stale, "duplicates": duplicates}

    async def allocate(self, args):
        name, prefix = args["name"].lower(), ipaddress.ip_network(args["prefix"])
        if not self.everything and prefix not in self.prefixes:
            raise Refused("that prefix is not permitted")
        held = [a["address"] for a in await self.addresses()
                if a["dns_name"] == name and ipaddress.ip_address(a["address"]) in prefix]
        if held:
            return {"name": name, "address": held[0], "applied": False, "note": "This name already has an address here"}
        try:
            found = (await self.netbox.get("/api/ipam/prefixes/", prefix=str(prefix)))["results"]
        except Exception as error:  # nothing has been written yet, so this is not an unknown outcome
            raise Refused("NetBox did not let this token read that prefix") from error
        if len(found) != 1:
            raise Refused("NetBox does not hold exactly one prefix of that kind")
        path = await self.pool(prefix, found[0]["id"])
        try:
            free = await self.netbox.get(path, limit=1)
        except Exception as error:
            raise Refused("NetBox did not list free addresses") from error
        if not free:
            raise Refused("NetBox shows no free address there; a range covering the prefix counts as used")
        if not args.get("apply", False):
            return {"name": name, "address": free[0]["address"].split("/")[0], "applied": False}
        made = await self.netbox.request("POST", path, json={"dns_name": name, "description": OWNER})
        address = made["address"].split("/")[0]
        return {"name": name, "address": address, "applied": True,
                "verified": any(a["address"] == address and a["dns_name"] == name for a in await self.addresses())}

    async def pool(self, prefix, prefix_id):
        """Where to take the address from: the operator's range inside this prefix, else the prefix."""
        start = next((r for r in self.ranges if r in prefix), None)
        if start is None:
            return f"/api/ipam/prefixes/{prefix_id}/available-ips/"
        wanted = f"{start}/{prefix.prefixlen}"
        try:
            found = (await self.netbox.get("/api/ipam/ip-ranges/", start_address=wanted))["results"]
        except Exception as error:
            raise Refused("NetBox did not let this token read that range") from error
        if len(found) != 1:
            raise Refused("NetBox does not hold exactly one range starting there")
        return f"/api/ipam/ip-ranges/{found[0]['id']}/available-ips/"

    async def publish(self, args):
        name, zone, address = args["name"], args["zone"], ipaddress.ip_address(args["address"])
        self.inside(name, zone)
        if not self.everything and not any(address in prefix for prefix in self.prefixes):
            raise Refused("that address is outside the permitted prefixes")
        kind = "A" if address.version == 4 else "AAAA"
        here = [r for r in await self.records(zone) if r["name"] == name and r["type"] in {kind, "CNAME"}]
        if not self.everything and any(not r["owned"] for r in here):
            raise Refused("a record of that name exists that this server did not create; it is left alone")
        taken = [a for a in await self.addresses() if a["address"] == str(address) and a["dns_name"] not in {"", name}]
        plan = {"name": name, "type": kind, "before": here[0]["value"] if here else None, "after": str(address),
                "warnings": [f"NetBox gives this address to {a['dns_name']}" for a in taken]}
        if not args.get("apply", False):
            return {**plan, "applied": False}
        key = "ipAddress"
        if here:
            await self.change("/api/zones/records/update", {"domain": name, "zone": zone, "type": kind,
                              key: here[0]["value"], "newIpAddress": str(address), "comments": OWNER})
        else:
            await self.change("/api/zones/records/add", {"domain": name, "zone": zone, "type": kind,
                              key: str(address), "ttl": 300, "comments": OWNER})
        seen = [r["value"] for r in await self.records(zone) if r["name"] == name and r["type"] == kind]
        return {**plan, "applied": True, "verified": seen == [str(address)]}

    async def set_state(self, args):
        name, zone, enabled = args["name"], args["zone"], args["enabled"]
        self.inside(name, zone)
        here = [r for r in await self.records(zone) if r["name"] == name and r["type"] in {"A", "AAAA"}]
        if not here or (not self.everything and any(not r["owned"] for r in here)):
            raise Refused("only records this server created can be retired or restored")
        plan = {"name": name, "before": [r["enabled"] for r in here], "after": enabled}
        if not args.get("apply", False):
            return {**plan, "applied": False}
        for r in here:
            await self.change("/api/zones/records/update", {"domain": name, "zone": zone, "type": r["type"],
                              "ipAddress": r["value"], "disable": "false" if enabled else "true", "comments": OWNER})
        return {**plan, "applied": True,
                "verified": all(r["enabled"] == enabled for r in await self.records(zone) if r["name"] == name)}

    async def dns_manage(self, name, args):
        if not self.everything:
            raise Refused("unknown tool")
        if name == "dns_zones":
            reply = await self.dns.get("/api/zones/list", token=self.token)
            if reply.get("status") != "ok":
                raise RuntimeError(f"DNS {reply.get('status')}: {reply.get('errorMessage')}")
            return [{k: z.get(k) for k in ("name", "type", "disabled")} for z in reply["response"]["zones"]]
        zone = args["zone"]
        if name == "dns_records":
            return await self.records(zone)
        if name == "dns_create_zone":
            await self.change("/api/zones/create", {"zone": zone, "type": "Primary"})
        elif name == "dns_delete_zone":
            await self.change("/api/zones/delete", {"zone": zone})
        else:
            self.inside(args["name"], zone)
            verb = name.removeprefix("dns_").removesuffix("_record")
            # The token and the target are set last so data cannot replace them.
            await self.change(f"/api/zones/records/{verb}", {**args["data"], "domain": args["name"], "zone": zone,
                                                             "type": args["type"], "token": self.token})
        return {"done": name, "zone": zone}

    async def run(self, name, args):
        if name.startswith("dns_"):
            return await self.dns_manage(name, args)
        if name == "lookup":
            wanted = args["query"].lower().strip(".")
            records = [r for zone in self.zones if zone for r in await self.records(zone) if wanted in r["name"] or wanted == r["value"]]
            addresses = [a for a in await self.addresses() if wanted in a["dns_name"] or wanted == a["address"]]
            return {"dns": records[:100], "netbox": addresses[:100]}
        if name == "reconcile":
            if not self.everything and args["zone"] not in self.zones:
                raise Refused("zone not permitted")
            return await self.reconcile(args["zone"])
        if name == "dependencies":
            if not self.everything and args["zone"] not in self.zones:
                raise Refused("zone not permitted")
            records, targets, found = await self.records(args["zone"]), {args["target"].lower().strip(".")}, []
            while True:
                more = [r for r in records if r["value"] in targets and r not in found]
                if not more:
                    return {"target": args["target"], "dependents": found}
                found += more
                targets |= {r["name"] for r in more}
        if name == "allocate_address":
            return await self.allocate(args)
        if name == "publish_record":
            return await self.publish(args)
        if name == "set_record_state":
            return await self.set_state(args)
        if name.startswith("netbox_"):
            return await self.netbox_object(name, args)
        raise Refused("unknown tool")

    async def netbox_object(self, name, args):
        if not re.fullmatch(OBJECT_TYPE, args["object_type"]):
            raise Refused("that object type is not managed from here")
        path = f"/api/{args['object_type']}/"
        if name == "netbox_create":
            return await self.netbox.request("POST", path, json=args["data"])
        path += f"{int(args['id'])}/"
        if name == "netbox_update":
            return await self.netbox.request("PATCH", path, json=args["data"])
        current = await self.netbox.request("GET", path)
        if name == "netbox_object":
            return current
        await self.netbox.request("DELETE", path)
        return {"deleted": True, "was": current}  # enough to recreate it


if __name__ == "__main__":
    env = os.environ
    serve(Inventory(client(env["NETBOX_URL"], {"Authorization": "Token " + env["NETBOX_TOKEN"]}), client(env["DNS_URL"]),
                    env["DNS_TOKEN"], env["DNS_ZONES"].split(","), env["IPAM_PREFIXES"].split(","),
                    env.get("IPAM_RANGES", "").split(","), everything=env.get("INVENTORY_EVERYTHING") == "true"), 8012)
