"""Curated provider policies generated from locally observed upstream schemas.

Each policy is a narrow, named operation over one upstream tool. Identifiers are
supplied by the operator at generation time; none belong in this repository.
"""
import json
import re
import uuid

# Version-specific candidates, not downloaded automatically.
PINS = {
    "mist": "mistmcp@git+https://github.com/tmunzer/mistmcp@343a9b4",
    "unifi": "unifi-network-mcp==0.62.0",
    # Writes with a Network API key, unmodified. Needs STUB_MODE=false, or it answers from a simulator.
    # The package of the same name on PyPI is unrelated; only ever install from this commit.
    "unifi-key": "mcp-unifi@git+https://github.com/pete-builds/mcp-unifi@946be725ab4335934bdea3de8dab36c1114fefb3",
}
UNIFI_KEY_READS = ["list_devices", "get_device_radios", "get_device_stats", "list_clients", "get_client_stats",
                   "get_client_sessions", "list_wlans", "list_networks", "get_network_details", "list_port_profiles",
                   "list_events", "list_alarms", "get_site_health", "get_system_info"]
# Configuration object types that do not normally carry credentials.
MIST_ORG_OBJECTS = ["org_sites", "org_wlans", "org_wlantemplates", "org_rftemplates",
                    "org_deviceprofiles", "org_sitegroups", "org_networks"]
MIST_SITE_OBJECTS = ["site_devices", "site_wlans"]
UNIFI_READS = {
    "unifi_get_system_info": "Controller version and health summary",
    "unifi_list_devices": "List adopted devices with status",
    "unifi_get_device_details": "Full details for one device",
    "unifi_get_device_radio": "Radio channel, width and power for one AP",
    "unifi_get_device_stats": "Historical statistics for one device",
    "unifi_list_clients": "List connected clients",
    "unifi_get_client_details": "Details for one client, including its AP or switch port",
    "unifi_list_networks": "List configured networks and VLANs",
    "unifi_list_wlans": "List wireless networks",
    "unifi_get_switch_ports": "Switch port overrides and profiles",
    "unifi_get_port_stats": "Live switch port link, PoE and traffic state",
    "unifi_list_port_profiles": "List switch port profiles",
    "unifi_get_network_health": "Site subsystem health",
    "unifi_list_events": "Recent controller events",
    "unifi_list_alarms": "Controller alarms",
    "unifi_get_wlan_details": "Configuration of one wireless network (secrets redacted)",
    "unifi_get_network_details": "Configuration of one network or VLAN",
    "unifi_get_port_profile_details": "Configuration of one switch port profile",
    "unifi_get_lldp_neighbors": "LLDP neighbours of a switch",
    "unifi_list_available_channels": "Radio channels allowed for the site",
    "unifi_list_blocked_clients": "Clients that are blocked",
    "unifi_get_client_sessions": "Past connection sessions for clients",
    "unifi_get_client_wifi_details": "Signal, rate and roaming details for a wireless client",
    "unifi_list_active_routes": "Active routing table",
    "unifi_list_routes": "Configured static routes",
    "unifi_list_nat_rules": "NAT rules",
    "unifi_list_firewall_zones": "Firewall zones",
    "unifi_list_firewall_policies": "Firewall policies",
    "unifi_list_vpn_servers": "VPN servers",
    "unifi_list_vpn_clients": "VPN client tunnels",
    "unifi_list_dns_records": "Local DNS records",
    "unifi_get_ips_events": "Intrusion prevention events",
}
MAC = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"
# Consoles use either 24-digit object IDs or UUIDs, depending on version.
OBJECT_ID = r"(?:[0-9a-f]{24}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})"


CORRELATED = {"list_devices", "list_clients", "search_device", "search_client"}
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _channel(extra):
    return {"type": "object", "additionalProperties": False, "required": ["channel", "bandwidth", "power"],
            "properties": {**extra, "power": {"type": "integer", "minimum": 5, "maximum": 17}}}


def mist_radio_schema():
    return {"type": "object", "required": ["payload"], "properties": {"payload": {
        "type": "object", "additionalProperties": False, "required": ["radio_config"],
        "properties": {"radio_config": {"type": "object", "additionalProperties": False,
            "required": ["band_24", "band_5"], "properties": {
                "band_24": _channel({"channel": {"enum": [1, 6, 11]}, "bandwidth": {"const": 20}}),
                "band_5": _channel({"channel": {"enum": [36, 40, 44, 48, 52, 56, 60, 64,
                                                        100, 104, 108, 112, 116, 132, 136, 140]},
                                    "bandwidth": {"enum": [20, 40, 80]}})}}}}}}


def propose(provider, catalog, org=None, target=None, site=None, ports=(), wlans=(), clients=(), port_profiles=(), reads=(), networks=(), everything=False):
    if provider not in PINS and provider != "generic":
        raise ValueError("unknown provider")
    observed = {t["name"]: t for t in catalog}
    result, skipped = {}, []

    def add(name, upstream, risk, description, **policy):
        entry = observed.get(upstream)
        if not entry:
            skipped.append({"tool": name, "reason": "not advertised"})
            return
        if risk == "read" and not (entry.get("annotations") or {}).get("readOnlyHint"):
            skipped.append({"tool": name, "reason": "not marked read-only"})
            return
        keys = set(policy.get("fixed_arguments", {})) | set(policy.get("allowed_arguments", {}))
        if not keys <= entry["inputSchema"].get("properties", {}).keys():
            skipped.append({"tool": name, "reason": "argument contract mismatch"})
            return
        # Some providers issue a one-time token with the preview and refuse to apply without it.
        if policy.get("preview_arguments") and "preview_token" in entry["inputSchema"].get("properties", {}):
            policy["fixed_arguments"] = {**policy["fixed_arguments"], "preview_token": None}
            policy["preview_arguments"] = {**policy["preview_arguments"], "preview_token": None}
            policy.update(preview_token_path="/preview_token", preview_token_argument="preview_token")
        if name != upstream:
            policy["upstream_tool"] = upstream
        # Inventory reads that need no caller arguments can answer cross-provider lookups.
        if name in CORRELATED and not set(entry["inputSchema"].get("required", [])) - set(policy.get("fixed_arguments", {})):
            policy["correlate"] = True
        result[name] = {"risk": risk, "description": description,
                        "schema_sha256": entry["schema_sha256"], "output_max_bytes": 1_000_000, **policy}

    if provider == "generic":
        # Any reviewed MCP server: admit only the read tools the operator names.
        for name in reads:
            add(name, name, "read", (observed.get(name, {}).get("description") or name)[:500])
    elif provider == "unifi-key":
        _unifi_key(add, observed, target, ports, wlans, clients, port_profiles, networks)
    elif provider == "mist":
        _mist(add, org, site, target, wlans)
    else:
        _unifi(add, target, ports, wlans, clients, port_profiles)
    if everything:
        _everything(provider, result, observed, org)
    return {"provider": provider, "candidate_package": PINS.get(provider), "tools": result, "skipped": skipped}


# Generic dispatchers run any operation by name, so no policy or confirmation could describe them.
DISPATCHERS = re.compile(r"execute|batch|tool_index|load_tools|confirm_destructive_action")
# Writes worth reading back even when any object may be targeted.
OPEN_READBACK = {"update_wlan": ("list_wlans", "_id", "wlan_id", "/updates",
                                 ("enabled", "hide_ssid", "name", "wlan_band", "security", "wpa_mode", "pmf_mode",
                                  "fast_roaming_enabled", "bss_transition", "uapsd_enabled", "networkconf_id",
                                  "ap_group_ids", "ap_group_mode")),
                 "rename_device": ("list_devices", "mac", "device_mac", "", ("name",))}


CLIENT_NAME = {"readback_tool": "get_client_details", "readback_arguments_from": {"mac_address": "/mac_address"},
               "readback_expect": {"/client/name": "/name"}}


def _everything(provider, result, observed, org):
    """Owner's opt-in: every operation the provider advertises, on any object. Deletes stay two-step."""
    for upstream, entry in observed.items():
        if DISPATCHERS.search(upstream):
            continue
        notes = entry.get("annotations") or {}
        name = upstream.removeprefix("mist_").removeprefix("unifi_")
        properties = entry["inputSchema"].get("properties", {})
        read = bool(notes.get("readOnlyHint"))
        # One operation may create, change and delete (Mist configuration objects); treat it as its worst case.
        deletes = re.search(r"delete|restore", upstream) or '"delete"' in json.dumps(entry["inputSchema"])
        risk = "read" if read else "destructive" if notes.get("destructiveHint") or deletes else "write"
        if read and name in result:
            continue
        rule = {"risk": risk, "schema_sha256": entry["schema_sha256"], "output_max_bytes": 1_000_000,
                "description": (entry.get("description") or name.replace("_", " "))[:500]}
        if name != upstream:
            rule["upstream_tool"] = upstream
        fixed = {"org_id": org} if provider == "mist" and "org_id" in properties else {}
        if not read:
            rule["confirmation"] = "plan" if risk == "destructive" else "direct"
            if "dry_run" in properties:
                fixed["dry_run"] = False
            if "confirm" in properties:
                fixed["confirm"] = True
            confirm = observed.get("confirm_destructive_action")
            if provider == "unifi-key" and risk == "destructive" and confirm:
                rule.update(confirm_tool="confirm_destructive_action", confirm_schema_sha256=confirm["schema_sha256"],
                            confirm_token_path="/token", confirm_token_argument="token")
        if fixed:
            rule["fixed_arguments"] = fixed
        if provider == "unifi" and name == "rename_client" and "get_client_details" in result:
            rule.update(CLIENT_NAME)
        if provider == "unifi-key" and name in OPEN_READBACK:
            tool, field, argument, root, fields = OPEN_READBACK[name]
            if tool in result:
                rule.update(readback_tool=tool, readback_select={field: f"/{argument}"},
                            readback_expect={f"/{f}": f"{root}/{f}" for f in fields})
        result[name] = rule


def _mist(add, org, site, target, wlans=()):
    if not org:
        raise ValueError("Mist requires the organization ID")
    uuid.UUID(org)
    fixed = {"org_id": org}
    where = f"Organization ID is fixed. "
    add("get_constants", "mist_get_constants", "read", "Valid insight metrics, event types and alarm definitions")
    add("search_device", "mist_search_device", "read", where + "Find APs and switches, status and firmware", fixed_arguments=fixed)
    add("search_client", "mist_search_client", "read", where + "Find wireless or wired clients", fixed_arguments=fixed)
    add("search_events", "mist_search_events", "read", where + "Device, client and alarm events", fixed_arguments=fixed)
    add("get_stats", "mist_get_stats", "read", where + "Live org or site statistics, including APs and clients", fixed_arguments=fixed)
    add("troubleshoot", "mist_troubleshoot", "read", where + "Marvis troubleshooting for a site or client", fixed_arguments=fixed)
    add("get_sle", "mist_get_sle", "read", "Service level experience for a site")
    add("get_insight_metrics", "mist_get_insight_metrics", "read", "Insight metrics for a site, client or AP",
        choices_tool="get_constants", choices_arguments={"object_type": "insight_metrics"}, choices_argument="/metric")
    add("get_site_rrm_info", "mist_get_site_rrm_info", "read", "RF channel planning, neighbours and events for a site")
    add("list_rogue_devices", "mist_list_rogue_devices", "read", "Neighbouring and rogue APs heard at a site")
    add("get_org_objects", "mist_get_configuration_objects", "read",
        "Read organization sites, WLANs, templates, RF templates and device profiles",
        fixed_arguments=fixed, allowed_arguments={"object_type": MIST_ORG_OBJECTS},
        argument_schema={"type": "object", "not": {"required": ["guest_mac"]}},
        argument_descriptions={
            "object_type": "Organization object type to read",
            "site_id": "Only with object_type org_sites, to read a single site",
            "object_id": "One object of this type; omit for all of them",
            "name": "Filter by name, case insensitive; prefix* and *substring* work"})
    add("get_site_objects", "mist_get_configuration_objects", "read",
        "Read site devices (configuration) and site WLANs. Set site_id; computed=true shows effective values",
        fixed_arguments=fixed, allowed_arguments={"object_type": MIST_SITE_OBJECTS},
        argument_schema={"type": "object", "required": ["site_id"], "not": {"required": ["guest_mac"]}},
        argument_descriptions={
            "object_type": "site_devices or site_wlans",
            "site_id": "Required: the site to read",
            "object_id": "One object of this type; omit for all of them",
            "name": "Filter WLANs by name; not supported for site_devices"})
    wlans = _ids(wlans, UUID, "WLAN IDs")
    if wlans:
        if not site:
            raise ValueError("Mist WLAN changes require the site ID")
        uuid.UUID(site)
        data = {"type": "object", "additionalProperties": False, "minProperties": 1, "properties": {
            "enabled": {"type": "boolean"}, "hide_ssid": {"type": "boolean"},
            "ssid": {"type": "string", "minLength": 1, "maxLength": 32, "pattern": "^[A-Za-z0-9 ._-]*$"}}}
        add("set_site_wlan", "mist_update_configuration_objects", "write",
            "Rename, enable, disable or hide an approved site WLAN. Organization template WLANs are not reachable",
            fixed_arguments={"org_id": org, "site_id": site, "object_type": "site_wlans", "action_type": "update"},
            allowed_arguments={"object_id": wlans}, confirmation="direct",
            argument_schema={"type": "object", "required": ["payload"], "properties": {"payload": data}},
            readback_tool="get_site_objects", readback_arguments={"object_type": "site_wlans", "site_id": site},
            readback_arguments_from={"object_id": "/object_id"},
            readback_expect={f"/result/{k}": f"/payload/{k}" for k in data["properties"]})
    if not (site and target):
        return
    uuid.UUID(site)
    uuid.UUID(target)
    pinned = {"org_id": org, "site_id": site, "object_id": target,
              "object_type": "site_devices", "action_type": "update"}
    common = {"fixed_arguments": pinned, "confirmation": "direct", "readback_tool": "get_site_objects",
              "readback_arguments": {"object_type": "site_devices", "site_id": site},
              "readback_arguments_from": {"object_id": "/object_id"}}

    def payload(properties):
        return {"type": "object", "required": ["payload"], "properties": {"payload": {
            "type": "object", "additionalProperties": False, "minProperties": 1, "properties": properties}}}

    add("set_ap_name", "mist_update_configuration_objects", "write",
        'Rename the approved AP. payload {"name": "..."}',
        argument_schema=payload({"name": {"type": "string", "maxLength": 32, "pattern": "^[A-Za-z0-9 ._-]*$"}}),
        readback_expect={"/result/name": "/payload/name"}, **common)
    add("set_ap_radio", "mist_update_configuration_objects", "write",
        "Set 2.4 and 5 GHz channel, width and per-chain power on the approved AP. Both bands are replaced, so read the current radio_config first and keep the band you are not changing",
        argument_schema=mist_radio_schema(), readback_expect={"/result/radio_config": "/payload/radio_config"}, **common)
    add("set_ap_led", "mist_update_configuration_objects", "write",
        'Turn the approved AP status LED on or off. payload {"led": {"enabled": false}}',
        argument_schema=payload({"led": {"type": "object", "additionalProperties": False, "required": ["enabled"],
                                         "properties": {"enabled": {"type": "boolean"}}}}),
        readback_expect={"/result/led": "/payload/led"}, **common)


def _ids(values, pattern, what):
    values = sorted({v.lower() for v in values})
    if any(not re.fullmatch(pattern, v) for v in values):
        raise ValueError(f"approved {what} are not in the expected format")
    return values


def _unifi_key(add, observed, target, ports, wlans, clients, port_profiles, networks):
    for name in UNIFI_KEY_READS:
        add(name, name, "read", name.replace("_", " ").capitalize())
    base = {"preview_arguments": {"dry_run": True}, "preview_expect": {"/dry_run": True}, "confirmation": "direct"}

    def write(name, description, fixed=None, risk="write", **policy):
        options = {**base, **policy, "fixed_arguments": {**(fixed or {}), "dry_run": False}}
        if risk == "destructive":
            options["confirmation"] = "plan"
        add(name, name, risk, description, **options)

    def readback(tool, field, argument, fields, root=""):
        return {"readback_tool": tool, "readback_select": {field: f"/{argument}"},
                "readback_expect": {f"/{f}": f"{root}/{f}" for f in fields}}

    ssid = {"type": "string", "minLength": 1, "maxLength": 32, "pattern": "^[A-Za-z0-9 ._-]*$"}
    passphrase = {"type": "string", "minLength": 8, "maxLength": 63}
    bands = {"enum": ["2g", "5g", "both"]}
    networks = _ids(networks, OBJECT_ID, "network IDs")
    if networks:
        write("create_wlan",
              "Create a guest-isolated WPA2 wireless network on an approved network. It broadcasts at once. "
              "The password is write-only and is never returned",
              {"security": "wpapsk", "wpa_mode": "wpa2", "is_guest": True},
              allowed_arguments={"network_id": networks},
              argument_schema={"type": "object", "required": ["name", "passphrase"], "properties": {
                  "name": ssid, "passphrase": passphrase, "hide_ssid": {"type": "boolean"}, "wlan_band": bands,
                  "ap_group_ids": {"type": ["array", "null"], "items": {"type": "string", "pattern": f"^{OBJECT_ID}$"}}}},
              readback_tool="list_wlans", readback_select={"name": "/name"},
              readback_expect={f"/{k}": f"/{k}" for k in ("name", "hide_ssid", "wlan_band", "is_guest")})

    wlans = _ids(wlans, OBJECT_ID, "WLAN IDs")
    if wlans:
        confirm = observed.get("confirm_destructive_action")
        if confirm:
            write("delete_wlan", "Delete an approved wireless network", risk="destructive",
                  allowed_arguments={"wlan_id": wlans}, confirm_tool="confirm_destructive_action",
                  confirm_schema_sha256=confirm["schema_sha256"], confirm_token_path="/token",
                  confirm_token_argument="token")
        updates = {"type": "object", "additionalProperties": False, "minProperties": 1, "properties": {
            "enabled": {"type": "boolean"}, "hide_ssid": {"type": "boolean"}, "name": ssid,
            "wlan_band": bands, "x_passphrase": passphrase}}
        write("update_wlan", "Rename, enable, disable, hide, re-band or set the password of an approved "
              "wireless network. The password (x_passphrase) is write-only and is never returned",
              allowed_arguments={"wlan_id": wlans},
              argument_schema={"type": "object", "required": ["updates"], "properties": {"updates": updates}},
              **readback("list_wlans", "_id", "wlan_id",
                         [k for k in updates["properties"] if k != "x_passphrase"], "/updates"))

    clients = _ids(clients, MAC, "client MACs")
    if clients:
        for name, text in (("reconnect_client", "Disconnect an approved client so it reconnects"),
                           ("block_client", "Block an approved client from the network"),
                           ("unblock_client", "Unblock an approved client")):
            write(name, text, allowed_arguments={"mac": clients})

    if not target:
        return
    target = target.lower()
    if not re.fullmatch(MAC, target):
        raise ValueError("UniFi target must be an approved device MAC")
    device = {"device_mac": target}
    if ports:
        if any(not isinstance(p, int) or not 1 <= p <= 52 for p in ports):
            raise ValueError("ports must be switch port numbers")
        profiles = _ids(port_profiles, OBJECT_ID, "port profile IDs")
        write("set_port_state", "Enable or disable an approved spare switch port, or set its PoE mode or approved profile",
              device, allowed_arguments={"port_idx": sorted(set(ports))},
              argument_schema={"type": "object", "properties": {"portconf_id": {"enum": [*profiles, None]}}})
        return
    write("rename_device", "Rename the approved device", device,
          **readback("list_devices", "mac", "device_mac", ["name"]))
    write("locate_device", "Flash the approved device's locate LED, or stop it", {"mac": target})
    write("restart_device", "Restart the approved device", {"mac": target}, risk="destructive")
    write("set_radio_tx_power", "Change transmit power on one radio of the approved AP", device)
    write("set_radio_channel", "Change channel or width on one radio of the approved AP", device)


def _unifi(add, target, ports, wlans=(), clients=(), port_profiles=()):
    for name, description in UNIFI_READS.items():
        extra = {"client_attachment": True} if name == "unifi_get_client_details" else {}
        add(name.removeprefix("unifi_"), name, "read", description, **extra)
    preview = {"preview_arguments": {"confirm": False},
               "preview_expect": {"/success": True, "/requires_confirmation": True},
               "success_expect": {"/success": True}, "confirmation": "direct"}
    confirm = {"fixed_arguments": {"confirm": True}}

    wlans = _ids(wlans, OBJECT_ID, "WLAN IDs")
    if wlans:
        only = {"allowed_arguments": {"wlan_id": wlans}}
        add("toggle_wlan", "unifi_toggle_wlan", "write", "Enable or disable an approved wireless network",
            **confirm, **only, **preview)
        data = {"type": "object", "additionalProperties": False, "minProperties": 1, "properties": {
            "enabled": {"type": "boolean"}, "hide_ssid": {"type": "boolean"},
            "name": {"type": "string", "minLength": 1, "maxLength": 32, "pattern": "^[A-Za-z0-9 ._-]*$"}}}
        add("set_wlan", "unifi_update_wlan", "write",
            "Rename, enable, disable or hide an approved wireless network", **confirm, **only,
            argument_schema={"type": "object", "required": ["update_data"], "properties": {"update_data": data}},
            readback_tool="get_wlan_details", readback_arguments_from={"wlan_id": "/wlan_id"},
            readback_expect={f"/details/{k}": f"/update_data/{k}" for k in ("enabled", "hide_ssid", "name")}, **preview)
        add("delete_wlan", "unifi_delete_wlan", "destructive", "Delete an approved wireless network",
            **confirm, **only, **{**preview, "confirmation": "plan"})

    clients = _ids(clients, MAC, "client MACs")
    if clients:
        only = {"allowed_arguments": {"mac_address": clients}}
        for name, upstream, text in (
                ("reconnect_client", "unifi_force_reconnect_client", "Disconnect an approved client so it reconnects"),
                ("block_client", "unifi_block_client", "Block an approved client from the network"),
                ("unblock_client", "unifi_unblock_client", "Unblock an approved client"),
                ("rename_client", "unifi_rename_client", "Set the friendly name of an approved client")):
            add(name, upstream, "write", text, **confirm, **only, **preview,
                **(CLIENT_NAME if name == "rename_client" else {}))

    if not target:
        return
    target = target.lower()
    if not re.fullmatch(MAC, target):
        raise ValueError("UniFi target must be an approved device MAC")
    pinned = {"mac_address": target, "confirm": True}

    def device_readback(field, argument):
        return {"readback_tool": "get_device_details", "readback_arguments_from": {"mac_address": "/mac_address"},
                "readback_expect": {f"/device/{field}": f"/{argument}"}}

    if ports:
        if any(not isinstance(p, int) or not 1 <= p <= 52 for p in ports):
            raise ValueError("ports must be switch port numbers")
        ports = sorted(set(ports))
        override = {"type": "object", "additionalProperties": False, "required": ["port_idx"],
                    "properties": {"port_idx": {"enum": ports},
                                   "name": {"type": "string", "maxLength": 32, "pattern": "^[A-Za-z0-9 ._-]*$"},
                                   "poe_mode": {"enum": ["auto", "off"]}}}
        profiles = _ids(port_profiles, OBJECT_ID, "port profile IDs")
        if profiles:
            override["properties"]["portconf_id"] = {"enum": profiles}
        add("set_spare_port", "unifi_set_switch_port_profile", "write",
            "Set the description, PoE mode or approved port profile of an approved spare switch port",
            fixed_arguments=pinned, argument_schema={"type": "object", "required": ["port_overrides"],
                "properties": {"port_overrides": {"type": "array", "minItems": 1, "maxItems": 1, "items": override}},
                "not": {"required": ["remove_port_idxs"]}},
            readback_tool="get_port_stats", readback_arguments_from={"mac_address": "/mac_address"},
            readback_items="/details/port_table", readback_select={"port_idx": "/port_overrides/0/port_idx"},
            readback_expect={f"/{k}": f"/port_overrides/0/{k}" for k in ("poe_mode", "name")},
            prior_tool="get_switch_ports", prior_arguments_from={"mac_address": "/mac_address"},
            prior_items="/details/port_overrides", prior_select={"port_idx": "/port_overrides/0/port_idx"},
            restore_tool="reset_spare_port",
            restore_arguments={"port_overrides": [], "remove_port_idxs": ["$/port_overrides/0/port_idx"]}, **preview)
        add("reset_spare_port", "unifi_set_switch_port_profile", "write",
            "Return one approved spare switch port to its default settings. port_overrides must be empty",
            fixed_arguments=pinned, argument_schema={"type": "object", "required": ["port_overrides", "remove_port_idxs"],
                "properties": {"port_overrides": {"type": "array", "maxItems": 0},
                               "remove_port_idxs": {"type": "array", "minItems": 1, "maxItems": 1,
                                                    "items": {"enum": ports}}}}, **preview)
        add("power_cycle_port", "unifi_power_cycle_port", "write", "Power cycle PoE on an approved spare switch port",
            fixed_arguments=pinned, allowed_arguments={"port_idx": ports}, **preview)
        return
    add("rename_device", "unifi_rename_device", "write", "Rename the approved device",
        fixed_arguments=pinned, **device_readback("name", "name"), **preview)
    add("set_device_led", "unifi_set_device_led", "write", "Set the approved device LED (on, off or default)",
        fixed_arguments=pinned, **device_readback("led_override", "led_state"), **preview)
    add("locate_device", "unifi_locate_device", "write", "Flash the approved device's locate LED, or stop it",
        fixed_arguments=pinned, **preview)
    add("reboot_device", "unifi_reboot_device", "destructive", "Reboot the approved device",
        fixed_arguments=pinned, **{**preview, "confirmation": "plan"})
    add("upgrade_device", "unifi_upgrade_device", "destructive",
        "Upgrade the approved device's firmware. It restarts; if the outcome is unknown, read the device before doing anything else",
        fixed_arguments=pinned, **{**preview, "confirmation": "plan"})
    add("set_ap_radio", "unifi_update_device_radio", "write", "Change channel, width or power on one radio of the approved AP",
        radio_tool="get_device_radio", fixed_arguments=pinned, argument_schema={"type": "object", "properties": {
            "radio": {"enum": ["ng", "na", "6e"]}, "tx_power_mode": {"enum": ["auto", "high", "medium", "low", "custom", None]}},
            "not": {"anyOf": [{"required": [k]} for k in ("vwire_enabled", "antenna_gain", "antenna_id",
                                                          "min_rssi_enabled", "min_rssi", "sens_level_enabled", "sens_level")]}},
        **preview)
