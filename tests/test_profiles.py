import unittest
from coldaisle_connect.profiles import propose
from coldaisle_connect.gateway import result_data
from mcp import types
from coldaisle_connect.config import Rule


def entry(name,props,read=False):
    return {"name":name,"inputSchema":{"type":"object","properties":{p:{} for p in props}},
            "annotations":{"readOnlyHint":read},"schema_sha256":"a"*64}


class ProfileTests(unittest.TestCase):
    def test_mist_profile_scopes_org_and_wlan(self):
        catalog=[entry("mist_get_device_stats",["org"],True),entry("mist_update_wlan",["org","wlan_id","body"])]
        target="12345678-1234-1234-1234-123456789abc"
        p=propose("mist",catalog,"example",target)
        rule=Rule.model_validate(p["tools"]["mist_update_wlan"])
        self.assertEqual(rule.fixed_arguments,{"org":"example","wlan_id":target})
        self.assertFalse(rule.argument_schema["properties"]["body"]["additionalProperties"])
        self.assertNotIn("mist_update_wlan",propose("mist",catalog,"example")["tools"])

    def test_unifi_preview_and_no_dispatcher(self):
        p=propose("unifi",[entry("unifi_reboot_device",["mac_address","confirm"]),entry("unifi_disrupt",[])],
                  target="02:00:00:00:00:01")
        rule=Rule.model_validate(p["tools"]["unifi_reboot_device"])
        self.assertFalse(rule.preview_arguments["confirm"])
        self.assertTrue(rule.fixed_arguments["confirm"])
        self.assertNotIn("unifi_disrupt",p["tools"])
        self.assertEqual(rule.success_expect,{"/success":True})

    def test_no_annotation_or_contract_mismatch_skipped(self):
        p=propose("mist",[entry("mist_get_device_stats",["org"]),entry("mist_update_wlan",["org"])],
                  "example","12345678-1234-1234-1234-123456789abc")
        self.assertFalse(p["tools"])

    def test_json_text_response(self):
        result=types.CallToolResult(content=[types.TextContent(type="text",text='{"success":false}')])
        self.assertEqual(result_data(result),{"success":False})
