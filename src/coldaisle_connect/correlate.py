"""Find one device or client across provider inventories, keeping the evidence for each answer."""
import re

FIELDS = ("name", "hostname", "mac", "ip", "model", "type", "status", "state", "ap_mac", "sw_mac",
          "sw_port", "port_idx", "essid", "ssid", "network", "vlan", "site_id", "last_seen")
COMPARED = ("name", "ip")
MAC_TEXT = re.compile(r"(?:[0-9a-f]{2}[:-]?){5}[0-9a-f]{2}", re.I)


def normal_mac(value):
    if isinstance(value, str) and MAC_TEXT.fullmatch(value):
        return re.sub(r"[:-]", "", value).lower()
    return None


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
