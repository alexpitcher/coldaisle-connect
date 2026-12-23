"""Find one device or client across provider inventories, keeping the evidence for each answer."""
import re

FIELDS = ("name", "hostname", "mac", "ip", "model", "type", "status", "state", "ap_mac", "sw_mac",
          "sw_port", "port_idx", "essid", "ssid", "network", "vlan", "site_id", "last_seen",
          "rssi", "signal", "snr", "noise", "tx_retries", "satisfaction", "roam_count", "uptime")
COMPARED = ("name", "ip")
MAC_TEXT = re.compile(r"(?:[0-9a-f]{2}[:-]?){5}[0-9a-f]{2}", re.I)


def normal_mac(value):
    if isinstance(value, str) and MAC_TEXT.fullmatch(value):
        return re.sub(r"[:-]", "", value).lower()
    return None


STALE_AFTER = 86400
# Where a provider says what a device hangs off. Only these are links; nothing is inferred.
PARENTS = (("ap_mac", None), ("sw_mac", "sw_port"), ("last_uplink_mac", "last_uplink_remote_port"),
           ("uplink.uplink_mac", "uplink.uplink_remote_port"), ("lldp_stat.chassis_id", "lldp_stat.port_id"))


def dig(data, path):
    for part in path.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    return data


def links(data):
    """Stated parent links, each with the field that said so."""
    if isinstance(data, dict):
        child = normal_mac(data.get("mac"))
        if child:
            for field, port_field in PARENTS:
                parent = normal_mac(dig(data, field))
                if parent and parent != child:
                    link = {"mac": child, "parent": parent, "evidence": field}
                    port = dig(data, port_field) if port_field else None
                    if isinstance(port, (str, int)):
                        link["parent_port"] = port
                    yield link
        for value in data.values():
            yield from links(value)
    elif isinstance(data, list):
        for value in data:
            yield from links(value)


def freshness(record, now):
    """"stale" or "current" from last_seen; "unknown" without it. Neither means offline."""
    seen = record.get("last_seen")
    if not isinstance(seen, (int, float)) or isinstance(seen, bool):
        return "unknown"
    return "stale" if now - (seen / 1000 if seen > 10**11 else seen) > STALE_AFTER else "current"


def link_conflicts(found):
    seen = {}
    for link in found:
        seen.setdefault(link["mac"], {}).setdefault(link["parent"], set()).add(link["source"])
    return [{"mac": mac, "field": "parent", "values": {p: sorted(s) for p, s in parents.items()}}
            for mac, parents in sorted(seen.items()) if len(parents) > 1]


def duplicates(found):
    """One source listing the same MAC as different things."""
    seen = {}
    for record in found:
        key = (record["source"], normal_mac(record["mac"]))
        seen.setdefault(key, set()).add(tuple(str(record.get(k, "")) for k in (*COMPARED, "site_id")))
    return [{"source": source, "mac": mac, "records": len(kinds)}
            for (source, mac), kinds in sorted(seen.items()) if len(kinds) > 1]


def records(data):
    """Every object in a provider answer that identifies itself with a MAC address."""
    if isinstance(data, dict):
        if normal_mac(data.get("mac")):
            yield {k: data[k] for k in FIELDS if isinstance(data.get(k), (str, int, float, bool))}
        for value in data.values():
            yield from records(value)
    elif isinstance(data, list):
        for value in data:
            yield from records(value)


def matches(record, query):
    if normal_mac(query):
        return normal_mac(record["mac"]) == normal_mac(query)
    wanted = query.lower()
    return any(wanted in str(record.get(k, "")).lower() for k in ("name", "hostname", "ip"))


def conflicts(found):
    """Fields on which sources disagree about the same MAC address."""
    seen = {}
    for record in found:
        for key in COMPARED:
            if record.get(key):
                seen.setdefault((normal_mac(record["mac"]), key), {}).setdefault(str(record[key]).lower(), set()).add(record["source"])
    return [{"mac": mac, "field": key, "values": {v: sorted(s) for v, s in values.items()}}
            for (mac, key), values in sorted(seen.items()) if len(values) > 1]
