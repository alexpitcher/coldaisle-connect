import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("launcher", Path(__file__).parent.parent / "scripts/unifi_key_writes.py")
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)
DEVICE = "a" * 24


class ExtraRequestTests(unittest.TestCase):
    def allowed(self, method, path):
        return launcher.extra_request_allowed(method, path, "default")

    def test_only_single_device_settings_may_be_written(self):
        self.assertTrue(self.allowed("PUT", f"/proxy/network/api/s/default/rest/device/{DEVICE}"))
        self.assertTrue(self.allowed("PUT", "/proxy/network/api/s/default/rest/device/01234567-89ab-cdef-0123-456789abcdef"))
        for method, path in [("PUT", "/proxy/network/api/s/default/rest/networkconf/" + DEVICE),
                             ("PUT", "/proxy/network/api/s/default/rest/device/" + DEVICE + "/x"),
                             ("PUT", "/proxy/network/api/s/other/rest/device/" + DEVICE),
                             ("POST", "/proxy/network/api/s/default/cmd/devmgr"),
                             ("DELETE", f"/proxy/network/api/s/default/rest/device/{DEVICE}")]:
            self.assertFalse(self.allowed(method, path), (method, path))

    def test_reads_stay_within_the_site(self):
        self.assertTrue(self.allowed("GET", "/proxy/network/api/s/default/stat/device"))
        self.assertTrue(self.allowed("GET", "/proxy/network/api/s/default/stat/device/02:00:00:00:00:01"))
        self.assertFalse(self.allowed("GET", "/proxy/network/api/s/other/stat/device"))
        self.assertFalse(self.allowed("GET", "/proxy/network/api/s/default/stat/../cmd/devmgr"))
