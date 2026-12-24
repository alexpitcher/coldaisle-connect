"""Read-only evidence about one wired switch port, from what the controller already reports.

Every section says where it came from and whether it is ok, empty, unsupported, denied or unavailable.
An empty section is not proof that nothing is attached.
"""
import time

STALE_SECONDS = 300
PORT_FIELDS = ("name", "enabled", "up", "speed", "full_duplex", "media", "op_mode", "forward", "is_uplink")


def stamp(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def mac(value):
    return str(value or "").lower().replace("-", ":")


def entries(data, key):
    """The list under details.<key>, <key> or result, whichever this provider uses."""
    if isinstance(data, list):
        return data
    if not isinstance(data, dict):
        return []
    for holder in (data.get("details"), data):
        if isinstance(holder, dict) and isinstance(holder.get(key), list):
            return holder[key]
    return data["result"] if isinstance(data.get("result"), list) else []


def section(state, source=None, **facts):
    return {"state": state, **({"source": source} if source else {}), **facts}


def listed(rows, source):
    return section("ok" if rows else "empty", source, entries=rows[:50])


def find_port(data, index):
    return next((p for p in entries(data, "port_table") if p.get("port_idx") == index), None)


def sample(port, at):
    return {"observed_at": stamp(at), "tx_bytes_per_second": port.get("tx_bytes-r", "unknown"),
            "rx_bytes_per_second": port.get("rx_bytes-r", "unknown")}


def current_or_historical(seen, now):
    if not isinstance(seen, (int, float)):
        return "unknown"
    return "current" if now - seen <= STALE_SECONDS else "historical"


def neighbours(data, index):
    return [{k: n[k] for k in ("chassis_id", "port_id", "is_wired") if k in n}
            for n in entries(data, "lldp_table") if n.get("local_port_idx") == index]


def places_clients(data):
    return any(c.get("sw_mac") or c.get("last_uplink_mac") for c in entries(data, "clients"))


def learned(data, switch, index, now):
    """Client records the controller last placed on this port. Not the switch forwarding table."""
    out = []
    for c in entries(data, "clients"):
        if mac(c.get("last_uplink_mac") or c.get("sw_mac")) != switch or \
                (c.get("last_uplink_remote_port") or c.get("sw_port")) != index:
            continue
        seen = c.get("last_seen")
        out.append({"mac": c.get("mac"), "ip": c.get("last_ip") or c.get("ip"), "hostname": c.get("hostname"),
                    "observed": current_or_historical(seen, now),
                    **({"last_seen": stamp(seen)} if isinstance(seen, (int, float)) else {})})
    return out


def override(data, index):
    found = next((o for o in entries(data, "port_overrides") if o.get("port_idx") == index), None)
    if found is None:
        return section("empty", note="No explicit override; the port uses the switch default")
    keys = ("name", "portconf_id", "native_networkconf_id", "tagged_vlan_mgmt", "excluded_networkconf_ids",
            "poe_mode", "op_mode", "port_security_enabled")
    return section("ok", settings={k: found[k] for k in keys if k in found})
