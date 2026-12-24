"""Facts a provider's short client summary leaves out, taken from its full record."""
import json
from datetime import datetime, timezone

from mcp import types

WIRED = {"switch_mac": "sw_mac", "switch_port": "sw_port", "rate_mbps": "wired_rate_mbps", "switch_depth": "sw_depth",
         "tx_bytes": "wired-tx_bytes", "rx_bytes": "wired-rx_bytes",
         "tx_packets": "wired-tx_packets", "rx_packets": "wired-rx_packets"}
WIRELESS = {"ap_mac": "ap_mac", "ssid": "essid", "radio": "radio", "channel": "channel", "signal_dbm": "signal",
            "tx_bytes": "tx_bytes", "rx_bytes": "rx_bytes", "tx_packets": "tx_packets", "rx_packets": "rx_packets"}
LAST = {"name": "last_uplink_name", "mac": "last_uplink_mac", "port": "last_uplink_remote_port"}


def seen(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return value or "unknown"


def attachment(client):
    """Zero is a reading; only an absent field is unknown."""
    wired = client.get("is_wired")
    fields = WIRED if wired else WIRELESS
    current = {name: client.get(key, "unknown") for name, key in fields.items()}
    last = {name: client[key] for name, key in LAST.items() if key in client}
    online = str(client.get("status", "")).lower() in {"online", "connected"}
    found = {"medium": "unknown" if wired is None else "wired" if wired else "wireless",
             "current" if online else "historical": current, "observed_at": seen(client.get("last_seen"))}
    if last:
        found["last_uplink"] = last
    return found


def with_attachment(summary, full):
    def data(result):
        if result.structuredContent is not None:
            return result.structuredContent
        return json.loads(result.content[0].text)

    try:
        reply = data(summary)
        record = None if full.isError else data(full)["client"]
        found = attachment(record) if record else {"medium": "unknown", "note": "The full record could not be read"}
        reply = {**reply, "attachment": found}
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return summary
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(reply))],
                                structuredContent=reply)
