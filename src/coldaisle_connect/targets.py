"""Operator-approved targets, derived from the rules that already restrict each tool.

A target is what a rule pins: fixed identifiers, or a single permitted value. Its ID is a hash, so a
caller cannot name a target that no rule describes, and arguments are still fixed by the rule.
"""
import hashlib
import re

from .policy import canonical

IDENTIFIER = re.compile(r"(^|_)(id|mac|ids|macs|mac_address|device_mac|device|port_idx|port_idxs|vmid|site|node)$|^(object_type)$")

SAME_ADDRESS = {"mac", "mac_address", "device_mac"}


def identity(rule):
    pinned = {k: v for k, v in rule.fixed_arguments.items() if IDENTIFIER.search(k) and isinstance(v, (str, int))}
    pinned.update({k: v[0] for k, v in rule.allowed_arguments.items() if IDENTIFIER.search(k) and len(v) == 1})
    # Providers name a device's address differently; it is one target either way.
    return {("device_mac" if k in SAME_ADDRESS else k): (v.lower() if k in SAME_ADDRESS else v) for k, v in pinned.items()}


def target_id(namespace, pinned):
    return "t_" + hashlib.sha256(canonical([namespace, pinned]).encode()).hexdigest()[:16]


def inventory(backends):
    """{target_id: {"instance", "label", "identity", "actions": {action: tool name}}}"""
    found = {}
    for backend in backends:
        for action, rule in backend.tools.items():
            pinned = identity(rule)
            key = target_id(backend.namespace, pinned)
            entry = found.setdefault(key, {"instance": backend.namespace, "label": backend.label or backend.namespace,
                                           "identity": pinned, "actions": {}})
            entry["actions"][action] = f"{backend.namespace}__{action}"
    return found
