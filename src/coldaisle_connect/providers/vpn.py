"""Tailscale: devices, expiry, and bounded enrolment and removal.

With "everything": true any device can be authorised, renamed, tagged, routed, expired or removed, and the
tailnet policy and DNS settings can be read and replaced.

A new enrolment key is written to a file on this host for the operator to deliver. It is never in a
reply, a log or the gateway's ledger.

Settings: TAILSCALE_TOKEN, TAILNET (default "-"), VPN_CATALOGUE ({"revocable": ["lab-*"], "tags":
["tag:lab"]}), VPN_DELIVERY_DIR, TAILSCALE_URL, MCP_PORT (8016).
"""
import os
import time
from datetime import datetime
from fnmatch import fnmatchcase

from .base import NAME, Api, catalogue, client, serve, spec
from ..refused import Refused

MAX_KEY_SECONDS = 7 * 86400


def epoch(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() if text else None


DEVICE_CHANGES = {"authorize": ("authorized", lambda v: {"authorized": True}),
                  "rename": ("name", lambda v: {"name": v}),
                  "set_tags": ("tags", lambda v: {"tags": v}),
                  "set_routes": ("routes", lambda v: {"routes": v}),
                  "set_key_expiry_disabled": ("key", lambda v: {"keyExpiryDisabled": bool(v)})}
DISRUPTIONS = {"deauthorize": ("authorized", {"authorized": False}), "expire_key": ("expire", {})}


class Vpn:
    def __init__(self, api, tailnet, revocable, tags, delivery, clock=time.time, everything=False):
        self.everything = bool(everything)
        self.api = Api(api, "Tailscale", ("GET", "POST", "DELETE"))
        self.tailnet, self.revocable, self.tags = tailnet, list(revocable), list(tags)
        self.delivery, self.clock = delivery, clock

    def tools(self):
        out = [
            spec("devices", "Every device: online, last seen, key expiry and whether it may be removed here"),
            spec("vpn_health", "Recovery view: subnet routers and exit nodes, offline devices and expiring keys"),
            spec("enrolments", "Unused enrolment keys and when they expire (identifiers only)"),
            spec("revoke_device", "Remove a listed device from the VPN. It loses access at once", ["device"], "destructive",
                 device=NAME),
            spec("revoke_enrolment", "Cancel an unused enrolment key", ["id"], "destructive", id=NAME),
        ]
        if self.everything:
            out += [
                spec("update_device", "Authorise, rename, tag, set routes or key expiry on a device", ["device", "change"],
                     "write", device=NAME, change={"enum": sorted(DEVICE_CHANGES)},
                     value={"description": "Name, list of tags or routes, or true/false"}),
                spec("disrupt_device", "Deauthorise a device or expire its key. It drops off the VPN",
                     ["device", "change"], "destructive", device=NAME, change={"enum": sorted(DISRUPTIONS)}),
                spec("get_policy", "The tailnet access policy"),
                spec("set_policy", "Replace the tailnet access policy. A mistake can cut off remote access", ["policy"],
                     "destructive", policy={"type": "object"}),
                spec("get_dns", "Tailnet nameservers, search paths and preferences"),
                spec("set_dns", "Replace one DNS setting", ["setting", "data"], "destructive",
                     setting={"enum": ["nameservers", "searchpaths", "preferences"]}, data={"type": "object"}),
            ]
        if (self.tags or self.everything) and self.delivery:
            out.append(spec("create_enrolment", "Make a single-use key for one tagged device, delivered as a file on the host",
                            ["tag", "purpose"], "destructive",
                            tag={"type": "string", "pattern": "^tag:[A-Za-z0-9-]{1,50}$"} if self.everything
                            else {"enum": self.tags},
                            purpose={"type": "string", "pattern": "^[A-Za-z0-9 -]{3,50}$"},
                            expires_in_seconds={"type": "integer", "minimum": 300, "maximum": MAX_KEY_SECONDS}))
        return out

    def may_revoke(self, device):
        return self.everything or any(fnmatchcase(device.get("hostname", ""), p) for p in self.revocable)

    async def list_devices(self):
        return (await self.api.get(f"/api/v2/tailnet/{self.tailnet}/devices", fields="all"))["devices"]

    async def enrolment(self, identifier):
        """The key, only if it enrols devices. The same list holds API tokens, which are left alone."""
        key = await self.api.get(f"/api/v2/tailnet/{self.tailnet}/keys/{identifier}")
        return key if key.get("capabilities", {}).get("devices", {}).get("create") is not None else None

    async def devices(self):
        out = []
        for d in await self.list_devices():
            seen, expires = epoch(d.get("lastSeen")), epoch(d.get("expires"))
            expiring = None if d.get("keyExpiryDisabled") or not expires else round((expires - self.clock()) / 86400, 1)
            out.append({"id": d.get("nodeId") or d.get("id"), "host": d.get("hostname"), "os": d.get("os"),
                        "tags": d.get("tags", []), "last_seen": d.get("lastSeen"),
                        "online": d.get("connectedToControl", bool(seen and self.clock() - seen < 300)),
                        "key_expires_in_days": expiring, "routes": d.get("enabledRoutes", []),
                        "may_revoke": self.may_revoke(d)})
        return out

    async def manage(self, name, args):
        if not self.everything:
            raise Refused("unknown tool")
        tailnet = f"/api/v2/tailnet/{self.tailnet}"
        if name == "get_policy":
            return await self.api.request("GET", tailnet + "/acl", headers={"Accept": "application/json"})
        if name == "set_policy":
            return await self.api.request("POST", tailnet + "/acl", json=args["policy"],
                                          headers={"Accept": "application/json"})
        if name == "get_dns":
            return {k: await self.api.get(f"{tailnet}/dns/{k}") for k in ("nameservers", "searchpaths", "preferences")}
        if name == "set_dns":
            return await self.api.request("POST", f"{tailnet}/dns/{args['setting']}", json=args["data"])
        device = next((d for d in await self.list_devices()
                       if args["device"] in (d.get("nodeId"), d.get("id"), d.get("hostname"))), None)
        if not device:
            raise Refused("no such device")
        if name == "update_device":
            path, body = DEVICE_CHANGES[args["change"]]
            body = body(args.get("value"))
        else:
            path, body = DISRUPTIONS[args["change"]]
        await self.api.request("POST", f"/api/v2/device/{device.get('nodeId') or device['id']}/{path}", raw=True, json=body)
        return {"device": device.get("hostname"), "change": args["change"], "done": True}

    async def run(self, name, args):
        if name == "devices":
            return await self.devices()
        if name == "vpn_health":
            devices = await self.devices()
            return {"routers": [d for d in devices if d["routes"]], "offline": [d["host"] for d in devices if not d["online"]],
                    "expiring_within_14_days": [d["host"] for d in devices
                                                if d["key_expires_in_days"] is not None and d["key_expires_in_days"] < 14]}
        keys = f"/api/v2/tailnet/{self.tailnet}/keys"
        if name == "enrolments":
            listed = [await self.enrolment(k["id"]) for k in (await self.api.get(keys)).get("keys") or []]
            return [{"id": k["id"], "expires": k.get("expires"), "purpose": k.get("description")} for k in listed if k]
        if name == "revoke_device":
            device = next((d for d in await self.list_devices()
                           if args["device"] in (d.get("nodeId"), d.get("id"), d.get("hostname"))), None)
            if not device or not self.may_revoke(device):
                raise Refused("that device is not listed as removable")
            await self.api.request("DELETE", f"/api/v2/device/{device.get('nodeId') or device['id']}", raw=True)
            gone = all(d.get("hostname") != device.get("hostname") for d in await self.list_devices())
            return {"device": device.get("hostname"), "removed": gone}
        if name == "revoke_enrolment":
            if not await self.enrolment(args["id"]):
                raise Refused("that is not a device enrolment key")
            await self.api.request("DELETE", f"{keys}/{args['id']}", raw=True)
            return {"id": args["id"], "cancelled": True}
        if name in {"update_device", "disrupt_device", "get_policy", "set_policy", "get_dns", "set_dns"}:
            return await self.manage(name, args)
        if name == "create_enrolment":
            if not self.everything and args["tag"] not in self.tags:
                raise Refused("that tag is not permitted")
            seconds = args.get("expires_in_seconds", 3600)
            made = await self.api.request("POST", keys, json={
                "capabilities": {"devices": {"create": {"reusable": False, "ephemeral": False, "preauthorized": True,
                                                        "tags": [args["tag"]]}}},
                "expirySeconds": seconds, "description": args["purpose"]})
            path = os.path.join(self.delivery, f"{made['id']}.key")
            try:
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as handle:
                    handle.write(made["key"] + "\n")
            except OSError:
                # A key nobody can receive must not stay usable.
                await self.api.request("DELETE", f"{keys}/{made['id']}", raw=True)
                raise RuntimeError("the key could not be delivered to the host, so it was cancelled") from None
            return {"id": made["id"], "delivered_to": path, "expires": made.get("expires"), "tag": args["tag"],
                    "note": "Collect the file on the host and delete it. The key is not shown here."}
        raise Refused("unknown tool")


if __name__ == "__main__":
    env = os.environ
    names = catalogue(env, "VPN_CATALOGUE")
    serve(Vpn(client(env.get("TAILSCALE_URL", "https://api.tailscale.com"),
                     {"Authorization": "Bearer " + env["TAILSCALE_TOKEN"]}), env.get("TAILNET", "-"),
              names.get("revocable", []), names.get("tags", []), env.get("VPN_DELIVERY_DIR"),
              everything=names.get("everything", False)), 8016)
