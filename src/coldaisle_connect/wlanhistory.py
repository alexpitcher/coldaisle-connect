"""Who used a wireless network, from the controller's own event log.

UniFi session records carry no SSID. Its system log does: each connect, disconnect and roam names the
WLAN it happened on, so history stays with that WLAN when a client later moves elsewhere. Nothing here
is inferred from where a client is now.
"""
from datetime import datetime, timezone

CONNECT, DISCONNECT, ROAM = "CLIENT_CONNECTED_WIRELESS", "CLIENT_DISCONNECTED_WIRELESS", "CLIENT_ROAMED"
BANDS = {"ng": "2.4GHz", "na": "5GHz", "6e": "6GHz"}
CLIENT_LIMIT = 200


def number(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def stamp(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ms else "unknown"


def param(event, key, field="name"):
    value = (event.get("parameters") or {}).get(key)
    found = value.get(field) if isinstance(value, dict) else None
    return found if found not in ("", None) else None


def known(value):
    """Zero is a reading; only an absent field is unknown."""
    return "unknown" if value is None else value


def kind(event):
    key = str(event.get("key") or "")
    return next((label for prefix, label in ((CONNECT, "connect"), (DISCONNECT, "disconnect"), (ROAM, "roam"))
                 if key.startswith(prefix)), None)


def matches(wlan_id, name, wanted):
    return wanted in (wlan_id, name)


def total(sessions, key):
    values = [s[key] for s in sessions if s[key] != "unknown"]
    return sum(values) if values else "unknown"


def history(events, wanted, offset=0, limit=50):
    rows = sorted((e for e in events if isinstance(e, dict) and kind(e)),
                  key=lambda e: e.get("timestamp") or 0, reverse=True)
    unattributed = sum(1 for e in rows if not (param(e, "WLAN", "id") or param(e, "WLAN")))
    mine = [e for e in rows if matches(param(e, "WLAN", "id"), param(e, "WLAN"), wanted)]
    clients, sessions, places = {}, [], {}
    for event in mine:
        what, at = kind(event), event.get("timestamp")
        mac = param(event, "CLIENT", "id") or "unknown"
        client = clients.setdefault(mac, {"mac": mac, "name": param(event, "CLIENT") or param(event, "CLIENT", "hostname") or "unknown",
                                          "last_event": stamp(at), "connects": 0, "disconnects": 0, "roams": 0})
        client["first_event"] = stamp(at)  # newest first, so the last one seen is the oldest
        client[what + "s"] += 1
        ap = param(event, "DEVICE_TO" if what == "roam" else "DEVICE") or "unknown"
        band = known(BANDS.get(param(event, "RADIO_BAND"), param(event, "RADIO_BAND")))
        place = places.setdefault((ap, band), {"ap": ap, "band": band, "connects": 0, "disconnects": 0, "roams_in": 0})
        place["roams_in" if what == "roam" else what + "s"] += 1
        if what == "disconnect":
            sessions.append({"client": mac, "name": client["name"], "ended_at": stamp(at), "ap": ap, "band": band,
                             "duration_seconds": known(number(param(event, "DURATION", "id"))),
                             "bytes_up": known(number(param(event, "DATA_UP", "id"))),
                             "bytes_down": known(number(param(event, "DATA_DOWN", "id"))),
                             "last_signal_dbm": known(number(param(event, "SIGNAL_STRENGTH")))})
    listed = list(clients.values())
    for client in listed:
        ended = [s for s in sessions if s["client"] == client["mac"]]
        client.update({key: total(ended, key) for key in ("duration_seconds", "bytes_up", "bytes_down")})
    page = sessions[offset:offset + limit]
    return {"clients": listed[:CLIENT_LIMIT], "clients_total": len(listed),
            "ended_sessions": page, "ended_sessions_total": len(sessions),
            "next_offset": offset + len(page) if offset + len(page) < len(sessions) else None,
            "totals": {key: total(sessions, key) for key in ("duration_seconds", "bytes_up", "bytes_down")},
            "by_ap_and_band": sorted(places.values(), key=lambda p: (str(p["ap"]), str(p["band"]))),
            "events": {label + "s": sum(1 for e in mine if kind(e) == label) for label in ("connect", "disconnect", "roam")},
            "events_without_a_wlan": unattributed}


def live(devices, ids, names):
    """Current access point counters for the WLAN. Cumulative since the radio last started."""
    out = []
    for device in devices:
        for vap in (device.get("vap_table") or []) if isinstance(device, dict) else []:
            if vap.get("wlanconf_id") in ids or vap.get("essid") in names:
                out.append({"ap": device.get("name") or device.get("mac"), "band": BANDS.get(vap.get("radio"), vap.get("radio")),
                            "up": known(vap.get("up")), "associated_now": known(vap.get("num_sta")),
                            "satisfaction": vap.get("satisfaction") if vap.get("num_sta") else "unknown",
                            "tx_bytes": known(vap.get("tx_bytes")), "rx_bytes": known(vap.get("rx_bytes"))})
    return out


NOTES = {
    "history": "Controller system log. A session is counted when it ends; a client still connected has no duration or "
               "traffic yet. bytes_up and bytes_down are the controller's own Data Used figures.",
    "live": "Access point counters since each radio last started, not for the window; tx is sent by the AP. "
            "They reset on restart and cannot be attributed to clients.",
}
