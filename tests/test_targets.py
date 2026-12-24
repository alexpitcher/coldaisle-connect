"""Two installations with the same site names: separate targets, no substitution, grants respected."""
import unittest

from coldaisle_connect.gateway import Gateway
from coldaisle_connect.targets import inventory

from test_change_safety import SCOPES, Base, config


class TargetTests(Base):
    async def only_target(self, subject="operator"):
        listed = await self.call("connect__targets", {}, subject)
        return {tuple(sorted(t["identity"].items())): t["target_id"] for t in listed["targets"]}

    async def test_a_target_is_used_by_id_under_the_same_rules(self):
        self.build()
        ids = await self.only_target()
        pinned = ids[(("device", "ap"),)] if (("device", "ap"),) in ids else None
        key = pinned or next(t for i, t in ids.items() if i)
        result = await self.call("connect__act", {"target_id": key, "action": "rename", "arguments": {"device": "ap", "label": "n"}})
        self.assertFalse(result.isError)
        refused = await self.call("connect__act", {"target_id": key, "action": "rename", "arguments": {"device": "other", "label": "x"}})
        self.assertTrue(refused.isError)
        self.assertEqual(len(self.device.writes), 1)

    async def test_revoked_grants_hide_the_target_and_refuse_the_action(self):
        self.build()
        keys = list((await self.only_target()).values())
        self.gateway.config.auth.grants = {"viewer": ["lab__show"]}
        listed = await self.call("connect__targets", {}, "viewer")
        self.assertEqual([t["actions"] for t in listed["targets"]], [1])
        for key in keys:
            result = await self.call("connect__act", {"target_id": key, "action": "rename",
                                                      "arguments": {"device": "ap", "label": "x"}}, "viewer")
            self.assertTrue(result.isError)
        self.assertEqual(self.device.writes, [])


class TwoInstallationTests(unittest.TestCase):
    def test_overlapping_site_names_stay_separate_targets(self):
        first, second = config().backends[0], config().backends[0]
        first.label, second.namespace, second.label = "North default", "other", "South default"
        found = inventory([first, second])
        self.assertEqual(len(found), len(inventory([first])) * 2)
        self.assertEqual({t["label"] for t in found.values()}, {"North default", "South default"})
        for target in found.values():
            self.assertTrue(all(name.startswith(target["instance"] + "__") for name in target["actions"].values()))

    def test_one_device_named_two_ways_is_one_target(self):
        backend = config().backends[0]
        first, second = list(backend.tools)[:2]
        for rule in (backend.tools[first], backend.tools[second]):
            rule.allowed_arguments = {}
        backend.tools[first].fixed_arguments = {"mac": "AA:BB:CC:00:00:01"}
        backend.tools[second].fixed_arguments = {"device_mac": "aa:bb:cc:00:00:01"}
        self.assertEqual(len({k for k, t in inventory([backend]).items() if t["identity"].get("device_mac")}), 1)
