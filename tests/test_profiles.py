import unittest

import jsonschema
from mcp import types

from coldaisle_connect.config import Rule
from coldaisle_connect.gateway import result_data
from coldaisle_connect.profiles import propose

ORG = "11111111-1111-1111-1111-111111111111"
SITE = "22222222-2222-2222-2222-222222222222"
AP = "33333333-3333-3333-3333-333333333333"
MAC = "02:00:00:00:00:01"


def entry(name, props, read=False):
    return {"name": name, "inputSchema": {"type": "object", "properties": {p: {} for p in props}},
            "annotations": {"readOnlyHint": read}, "schema_sha256": "a" * 64}


def mist_catalog():
    scope = ["org_id", "site_id", "object_id", "object_type"]
    return [entry("mist_search_device", ["org_id"], True), entry("mist_get_configuration_objects", scope, True),
            entry("mist_update_configuration_objects", [*scope, "action_type", "payload"]),
            entry("mist_utilities", ["device_id"])]


class ProfileTests(unittest.TestCase):
    def test_mist_writes_are_pinned_to_one_device(self):
        tools = propose("mist", mist_catalog(), ORG, AP, SITE)["tools"]
        for name in ("set_ap_name", "set_ap_radio", "set_ap_led"):
            rule = Rule.model_validate(tools[name])
            self.assertEqual(rule.upstream_tool, "mist_update_configuration_objects")
            self.assertEqual(rule.fixed_arguments["object_id"], AP)
            self.assertEqual(rule.fixed_arguments["object_type"], "site_devices")
        self.assertNotIn("mist_utilities", str(tools))
        self.assertNotIn("set_ap_name", propose("mist", mist_catalog(), ORG)["tools"])

    def test_mist_payloads_reject_unreviewed_fields(self):
        tools = propose("mist", mist_catalog(), ORG, AP, SITE)["tools"]
        band = {"channel": 36, "bandwidth": 40, "power": 10}
        radio = {"payload": {"radio_config": {"band_24": {"channel": 1, "bandwidth": 20, "power": 10}, "band_5": band}}}
        jsonschema.validate(radio, tools["set_ap_radio"]["argument_schema"])
        for bad in ({"payload": {"radio_config": {"band_5": band}}},
                    {"payload": {**radio["payload"], "ip_config": {}}}):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(bad, tools["set_ap_radio"]["argument_schema"])
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate({"payload": {"switch_config": {}}}, tools["set_ap_name"]["argument_schema"])

    def test_unifi_ports_are_allowlisted_and_previewed(self):
        catalog = [entry("unifi_set_switch_port_profile", ["mac_address", "confirm", "port_overrides"]),
                   entry("unifi_disrupt", [])]
        tools = propose("unifi", catalog, target=MAC, ports=[20])["tools"]
        rule = Rule.model_validate(tools["set_spare_port"])
        self.assertFalse(rule.preview_arguments["confirm"])
        jsonschema.validate({"port_overrides": [{"port_idx": 20, "poe_mode": "off"}]}, rule.argument_schema)
        for bad in ([{"port_idx": 1, "poe_mode": "off"}], [{"port_idx": 20, "native_networkconf_id": "x"}]):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate({"port_overrides": bad}, rule.argument_schema)
        self.assertNotIn("unifi_disrupt", str(tools))

    def test_no_annotation_or_contract_mismatch_skipped(self):
        catalog = [entry("mist_search_device", ["org_id"]), entry("mist_get_configuration_objects", ["org_id"], True)]
        self.assertFalse(propose("mist", catalog, ORG)["tools"])

    def test_json_text_response(self):
        result = types.CallToolResult(content=[types.TextContent(type="text", text='{"success":false}')])
        self.assertEqual(result_data(result), {"success": False})


class PreviewTokenTests(unittest.TestCase):
    def test_token_is_carried_when_the_provider_issues_one(self):
        catalog = [{"name": "unifi_rename_device", "schema_sha256": "0" * 64, "annotations": {},
                    "inputSchema": {"properties": {k: {} for k in ("mac_address", "name", "confirm", "preview_token")}}}]
        rule = propose("unifi", catalog, target="02:00:00:00:00:01")["tools"]["rename_device"]
        self.assertEqual(rule["preview_token_argument"], "preview_token")
        self.assertIn("preview_token", rule["fixed_arguments"])


def _catalog(*names):
    read = {"unifi_get_device_details", "unifi_get_wlan_details"}
    keys = ("mac_address", "name", "led_state", "enabled", "confirm", "wlan_id", "update_data", "port_overrides",
            "remove_port_idxs", "port_idx", "radio", "tx_power_mode")
    return [{"name": n, "schema_sha256": "0" * 64, "annotations": {"readOnlyHint": n in read},
             "inputSchema": {"properties": {k: {} for k in keys}}} for n in names]


class OperationCoverageTests(unittest.TestCase):
    MAC = "02:00:00:00:00:01"

    def test_firmware_upgrade_needs_a_plan_and_an_approved_device(self):
        catalog = _catalog("unifi_upgrade_device")
        self.assertEqual(propose("unifi", catalog)["tools"], {})
        rule = propose("unifi", catalog, target=self.MAC)["tools"]["upgrade_device"]
        self.assertEqual((rule["risk"], rule["confirmation"]), ("destructive", "plan"))
        self.assertEqual(rule["fixed_arguments"]["mac_address"], self.MAC)
        Rule.model_validate(rule)

    def test_network_and_client_writes_require_approved_ids(self):
        catalog = _catalog("unifi_toggle_wlan", "unifi_block_client", "unifi_reboot_device")
        self.assertEqual(propose("unifi", catalog)["tools"], {})
        tools = propose("unifi", catalog, wlans=["A" * 24], clients=[self.MAC], target=self.MAC)["tools"]
        self.assertEqual(tools["toggle_wlan"]["allowed_arguments"], {"wlan_id": ["a" * 24]})
        self.assertEqual(tools["block_client"]["allowed_arguments"], {"mac_address": [self.MAC]})
        self.assertEqual((tools["reboot_device"]["risk"], tools["reboot_device"]["confirmation"]), ("destructive", "plan"))
        for rule in tools.values():
            Rule.model_validate(rule)
        with self.assertRaises(ValueError):
            propose("unifi", catalog, wlans=["not-an-id"])
        with self.assertRaises(ValueError):
            propose("unifi", catalog, clients=["everyone"])


class PortLifecycleTests(unittest.TestCase):
    MAC = "02:00:00:00:00:01"

    def test_port_changes_are_read_back_and_reset_only_approved_ports(self):
        import jsonschema
        catalog = _catalog("unifi_get_port_stats", "unifi_set_switch_port_profile")
        catalog[0]["annotations"] = {"readOnlyHint": True}
        tools = propose("unifi", catalog, target=self.MAC, ports=[5, 6])["tools"]
        self.assertEqual(tools["set_spare_port"]["readback_items"], "/details/port_table")
        reset = tools["reset_spare_port"]["argument_schema"]
        jsonschema.validate({"port_overrides": [], "remove_port_idxs": [5]}, reset)
        for bad in ({"port_overrides": [], "remove_port_idxs": [1]},
                    {"port_overrides": [], "remove_port_idxs": [5, 6]},
                    {"port_overrides": [{"port_idx": 5}], "remove_port_idxs": [5]}):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(bad, reset)
        write = tools["set_spare_port"]["argument_schema"]
        for bad in ({"port_overrides": [{"port_idx": 1}]},  # uplink or unapproved port
                    {"port_overrides": [{"port_idx": 5, "portconf_id": "f" * 24}]},
                    {"port_overrides": [{"port_idx": 5, "autoneg": False}]},  # unexpected nested field
                    {"port_overrides": [{"port_idx": 5}], "remove_port_idxs": [6]}):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(bad, write)


class ListReadbackTests(unittest.TestCase):
    def test_nested_list_item_is_selected_and_undo_rewrites_list_arguments(self):
        from coldaisle_connect.gateway import put_path, select
        data = {"details": {"port_table": [{"port_idx": 5, "poe_mode": "off"}, {"port_idx": 6, "poe_mode": "auto"}]}}
        args = {"port_overrides": [{"port_idx": 5, "poe_mode": "off"}]}
        row = select(data, {"port_idx": "/port_overrides/0/port_idx"}, args, "/details/port_table")
        self.assertEqual(row["poe_mode"], "off")
        put_path(args, "/port_overrides/0/poe_mode", "auto")
        self.assertEqual(args["port_overrides"][0]["poe_mode"], "auto")
