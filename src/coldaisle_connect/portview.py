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


COUNTERS = ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets")


def sample(port, at):
    return {"observed_at": stamp(at), "tx_bytes_per_second": port.get("tx_bytes-r", "unknown"),
            "rx_bytes_per_second": port.get("rx_bytes-r", "unknown")}


def counters(first, second=None):
    """Totals where the switch reports them, with the change between two readings. Zero is a reading."""
    totals = {k: first[k] for k in COUNTERS if k in first}
    if not totals:
        return section("unsupported", note="This switch reports rates only")
    out = section("ok", totals=totals)
    if second:
        # A counter that went backwards was reset or rolled over; a delta would be invented.
        out["delta"] = {k: second[k] - v if second.get(k, -1) >= v else "counter_reset" for k, v in totals.items()}
        out["totals"] = {k: second.get(k, v) for k, v in totals.items()}
        if not any(v for v in out["delta"].values()):
            out["note"] = "Unchanged totals can mean the controller has not refreshed them, not that no traffic passed"
    return out


def vlans(override, networks):
    """Native and tagged VLANs by name, from the port override and the network list."""
    known = {n.get("_id"): {"name": n.get("name"), "vlan": n.get("vlan", "untagged")} for n in networks}
    if not override or "native_networkconf_id" not in override and "excluded_networkconf_ids" not in override:
        return section("empty", note="No explicit VLAN setting on the port; the switch default applies")
    native = override.get("native_networkconf_id")
    mode = override.get("tagged_vlan_mgmt")
    excluded = set(override.get("excluded_networkconf_ids") or [])
    if mode == "block_all":
        tagged = []
    elif mode in ("auto", "custom") or "excluded_networkconf_ids" in override:
        tagged = [v for k, v in known.items() if k != native and k not in excluded]
    else:
        tagged = "unknown"
    return section("ok", native=known.get(native, "default" if not native else "unknown"), tagged=tagged)


def uplink_conflict(uplink, port_speed):
    """What a device behind this port says about its own link, against what the switch says."""
    speed = uplink.get("speed")
    if speed is None:
        return {"device_speed": "unknown"}
    return {"device_speed": speed, "switch_speed": port_speed, "conflict": speed != port_speed}


def raw_override(data, index):
    return next((o for o in entries(data, "port_overrides") if o.get("port_idx") == index), None)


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


def colon_mac(value):
    digits = "".join(c for c in str(value or "").lower() if c in "0123456789abcdef")
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2)) if len(digits) == 12 else None


def monitored_port(data, index):
    """The monitoring system's record for a numbered port, only when exactly one matches."""
    rows = [p for p in entries(data, "ports") if isinstance(p, dict)]
    found = [p for p in rows if str(p.get("ifName", "")).rsplit("/", 1)[-1] == str(index) and "/" in str(p.get("ifName", ""))]
    found = found or [p for p in rows if p.get("ifIndex") == index]
    return found[0] if len(found) == 1 else None
