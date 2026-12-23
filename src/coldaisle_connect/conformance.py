"""Check a configured backend against what its provider advertises now, before and after upgrades."""
from .gateway import Gateway
from .policy import fingerprint


def review(backend, tools):
    """Failures block use of a tool; warnings mark changes that cannot be verified or undone."""
    catalog = {t.name: t for t in tools}
    failures, warnings = [], []
    for name, rule in backend.tools.items():
        tool = catalog.get(rule.upstream_tool or name)
        if tool is None:
            failures.append({"tool": name, "problem": "not_advertised"})
            continue
        if rule.schema_sha256 and fingerprint(tool) != rule.schema_sha256:
            failures.append({"tool": name, "problem": "contract_changed_since_review"})
        elif rule.risk == "read" and not Gateway.check_annotation(tool, rule):
            failures.append({"tool": name, "problem": "not_marked_read_only"})
        try:
            Gateway.schema(tool, rule)
        except ValueError:
            failures.append({"tool": name, "problem": "argument_contract_mismatch"})
        if rule.risk != "read" and not rule.readback_expect:
            warnings.append({"tool": name, "problem": "no_readback_so_no_diff_or_undo"})
    return {"backend": backend.namespace, "checked": len(backend.tools), "advertised": len(catalog),
            "unused": sorted(set(catalog) - {r.upstream_tool or n for n, r in backend.tools.items()}),
            "failures": failures, "warnings": warnings}
