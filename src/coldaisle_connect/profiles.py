"""Curated provider policies generated from locally observed upstream schemas."""
import re
import uuid

# These are version-specific candidates, not downloaded automatically.
PINS = {"mist":"juniper-mist-mcp==0.1.0","unifi":"unifi-network-mcp==0.62.0"}


def propose(provider, catalog, org=None, target=None):
    if provider == "mist" and not org:
        raise ValueError("Mist requires a single configured organization alias")
    if provider not in PINS:
        raise ValueError("unknown provider")
    observed = {t["name"]:t for t in catalog}
    result, skipped = {}, []

    def add(name, risk, description, **policy):
        entry = observed.get(name)
        if not entry:
            skipped.append({"tool":name,"reason":"not advertised"})
            return
        if risk == "read" and not (entry.get("annotations") or {}).get("readOnlyHint"):
            skipped.append({"tool":name,"reason":"not marked read-only"})
            return
        keys = set(policy.get("fixed_arguments",{})) | set(policy.get("allowed_arguments",{}))
        if not keys <= entry["inputSchema"].get("properties",{}).keys():
            skipped.append({"tool":name,"reason":"argument contract mismatch"})
            return
        result[name]={"risk":risk,"description":description,"schema_sha256":entry["schema_sha256"],**policy}

    if provider == "mist":
        for name, description in [
            ("mist_get_device_stats","Read Mist device telemetry in the approved organization"),
            ("mist_get_client_stats","Read Mist client telemetry in the approved organization"),
            ("mist_get_sle_summary","Read Mist service levels in the approved organization"),
            ("mist_get_inventory","Read Mist inventory in the approved organization")]:
            add(name,"read",description,fixed_arguments={"org":org})
        if target:
            uuid.UUID(target)
            add("mist_update_wlan","write","Update name or enabled state of one approved test WLAN",
                fixed_arguments={"org":org,"wlan_id":target},success_expect={"/error":False},
                output_paths=["/error","/status_code"],
                argument_schema={"type":"object","required":["org","wlan_id","body"],
                    "properties":{"org":{"const":org},"wlan_id":{"const":target},"body":{"type":"object",
                        "minProperties":1,"additionalProperties":False,
                        "properties":{"ssid":{"type":"string","minLength":1,"maxLength":32},
                                      "enabled":{"type":"boolean"}}}},"additionalProperties":False})
    else:
        for name,description in [
            ("unifi_list_devices","List devices on the configured controller"),
            ("unifi_list_clients","List clients on the configured controller"),
            ("unifi_get_device_stats","Get device statistics on the configured controller")]:
            add(name,"read",description)
        if target:
            if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}",target):
                raise ValueError("UniFi target must be an approved device MAC")
            add("unifi_reboot_device","write","Restart one designated non-critical test device",
                fixed_arguments={"mac_address":target,"confirm":True},
                preview_arguments={"confirm":False},
                preview_expect={"/success":True,"/requires_confirmation":True},
                success_expect={"/success":True},
                output_paths=["/success"])
    return {"provider":provider,"candidate_package":PINS[provider],"tools":result,"skipped":skipped}
