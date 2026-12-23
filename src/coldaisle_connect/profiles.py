"""Curated provider policies generated from locally observed upstream schemas.

Each policy is a narrow, named operation over one upstream tool. Identifiers are
supplied by the operator at generation time; none belong in this repository.
"""
import re
import uuid

# Version-specific candidates, not downloaded automatically.
PINS = {
    "mist": "mistmcp@git+https://github.com/tmunzer/mistmcp@343a9b4",
    "unifi": "unifi-network-mcp==0.62.0",
}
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
}
MAC = r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}"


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


def propose(provider, catalog, org=None, target=None, site=None, ports=()):
    if provider not in PINS:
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
        result[name] = {"risk": risk, "description": description,
                        "schema_sha256": entry["schema_sha256"], "output_max_bytes": 1_000_000, **policy}

    if provider == "mist":
        _mist(add, org, site, target)
    else:
        _unifi(add, target, ports)
    return {"provider": provider, "candidate_package": PINS[provider], "tools": result, "skipped": skipped}


def _mist(add, org, site, target):
    if not org:
        raise ValueError("Mist requires the organization ID")
    uuid.UUID(org)
    fixed = {"org_id": org}
    where = f"Organization ID is fixed. "
    add("search_device", "mist_search_device", "read", where + "Find APs and switches, status and firmware", fixed_arguments=fixed)
    add("search_client", "mist_search_client", "read", where + "Find wireless or wired clients", fixed_arguments=fixed)
    add("search_events", "mist_search_events", "read", where + "Device, client and alarm events", fixed_arguments=fixed)
    add("get_stats", "mist_get_stats", "read", where + "Live org or site statistics, including APs and clients", fixed_arguments=fixed)
    add("troubleshoot", "mist_troubleshoot", "read", where + "Marvis troubleshooting for a site or client", fixed_arguments=fixed)
    add("get_sle", "mist_get_sle", "read", "Service level experience for a site")
    add("get_insight_metrics", "mist_get_insight_metrics", "read", "Insight metrics for a site, client or AP")
    add("get_site_rrm_info", "mist_get_site_rrm_info", "read", "RF channel planning, neighbours and events for a site")
    add("list_rogue_devices", "mist_list_rogue_devices", "read", "Neighbouring and rogue APs heard at a site")
    add("get_org_objects", "mist_get_configuration_objects", "read",
        "Read organization sites, WLANs, templates, RF templates and device profiles",
        fixed_arguments=fixed, allowed_arguments={"object_type": MIST_ORG_OBJECTS})
    add("get_site_objects", "mist_get_configuration_objects", "read",
        "Read site devices (configuration) and site WLANs. Set site_id; computed=true shows effective values",
        fixed_arguments=fixed, allowed_arguments={"object_type": MIST_SITE_OBJECTS})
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


def _unifi(add, target, ports):
    for name, description in UNIFI_READS.items():
        add(name.removeprefix("unifi_"), name, "read", description)
    if not target:
        return
    target = target.lower()
    if not re.fullmatch(MAC, target):
        raise ValueError("UniFi target must be an approved device MAC")
    pinned = {"mac_address": target, "confirm": True}
    preview = {"preview_arguments": {"confirm": False},
               "preview_expect": {"/success": True, "/requires_confirmation": True},
               "success_expect": {"/success": True}, "confirmation": "direct"}
    if ports:
        if any(not isinstance(p, int) or not 1 <= p <= 52 for p in ports):
            raise ValueError("ports must be switch port numbers")
        override = {"type": "object", "additionalProperties": False, "required": ["port_idx"],
                    "properties": {"port_idx": {"enum": sorted(set(ports))},
                                   "name": {"type": "string", "maxLength": 32, "pattern": "^[A-Za-z0-9 ._-]*$"},
                                   "poe_mode": {"enum": ["auto", "off"]}}}
        add("set_spare_port", "unifi_set_switch_port_profile", "write",
            "Set the description or PoE mode of an approved spare switch port",
            fixed_arguments=pinned, argument_schema={"type": "object", "required": ["port_overrides"],
                "properties": {"port_overrides": {"type": "array", "minItems": 1, "maxItems": 1, "items": override}},
                "not": {"required": ["remove_port_idxs"]}}, **preview)
        return
    add("rename_device", "unifi_rename_device", "write", "Rename the approved device",
        fixed_arguments=pinned, **preview)
    add("set_device_led", "unifi_set_device_led", "write", "Set the approved device LED (on, off or default)",
        fixed_arguments=pinned, **preview)
    add("set_ap_radio", "unifi_update_device_radio", "write", "Change channel, width or power on one radio of the approved AP",
        fixed_arguments=pinned, argument_schema={"type": "object", "properties": {
            "radio": {"enum": ["ng", "na", "6e"]}, "tx_power_mode": {"enum": ["auto", "high", "medium", "low", "custom", None]}},
            "not": {"anyOf": [{"required": [k]} for k in ("vwire_enabled", "antenna_gain", "antenna_id",
                                                          "min_rssi_enabled", "min_rssi", "sens_level_enabled", "sens_level")]}},
        **preview)
