"""Explicit per-tool policy over upstream MCP servers. No vendor API duplication."""
from __future__ import annotations

import asyncio
import contextlib
import difflib
import json
import hashlib
import logging
import re
import time
from collections import deque
from fnmatch import fnmatchcase
from contextlib import asynccontextmanager
from pathlib import Path
from copy import deepcopy

import httpx
import jsonschema
from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from . import correlate
from .config import Config, Backend, Rule
from .ledger import Ledger
from .approvals import Approvals
from .policy import fingerprint, check_nested, project, resolve, canonical, local_schema, matches, pointer_parts
from . import portview, targets, wlanhistory
from .refused import MARK
from .summaries import with_attachment

LOG = logging.getLogger("coldaisle.audit")
SENSITIVE = re.compile(r"password|passphrase|secret|token|api.?key|private.?key|credential|psk|community|authorization|cookie|pin.?code|magic|claim.?code|auth.?key|x_ssh", re.I)


def redact(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if SENSITIVE.search(k) else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    # Key material can sit inside a free-text field, such as a VPN configuration blob.
    if isinstance(value, str) and "PRIVATE KEY-----" in value:
        return "[REDACTED]"
    return value


def structured(result):
    """Structured content, unwrapping servers that return JSON as a string under "result".

    Left as a string, key-based redaction and pointer checks could not see inside it.
    """
    content = result.structuredContent
    if isinstance(content, dict) and list(content) == ["result"] and isinstance(content["result"], str):
        try:
            parsed = json.loads(content["result"])
        except ValueError:
            return content
        if isinstance(parsed, dict):
            return parsed
        if isinstance(parsed, list):
            return {"result": parsed}
    return content


def select(data, selectors, arguments, items_at=None):
    """Pick the one item of a list reply that belongs to the object being changed."""
    if items_at:
        data = resolve(data, items_at)
    if not selectors:
        return data
    items = data.get("result") if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("read did not return a list")
    wanted = {field: canonical(resolve(arguments, path)).lower() for field, path in selectors.items()}
    found = [item for item in items if isinstance(item, dict)
             and all(field in item and canonical(item[field]).lower() == value for field, value in wanted.items())]
    if len(found) != 1:
        raise ValueError("object not found exactly once")
    return found[0]


def sanitize(result: types.CallToolResult, rule: Rule) -> types.CallToolResult:
    if result.isError:
        return failure(upstream_error(result))
    if result.structuredContent is not None:
        data = redact(project(structured(result), rule.output_paths))
        payload = json.dumps(data)
        if len(payload.encode()) > rule.output_max_bytes:
            return failure("Upstream result exceeded output policy.")
        blocks = [types.TextContent(type="text", text=payload)]
        return types.CallToolResult(content=blocks, structuredContent=data)
    blocks = []
    for block in result.content:
        if not isinstance(block, types.TextContent):
            continue
        try:
            data = redact(project(json.loads(block.text), rule.output_paths))
            blocks.append(types.TextContent(type="text", text=json.dumps(data)))
        except (ValueError, TypeError):
            if rule.allow_plain_text and not rule.output_paths:
                blocks.append(types.TextContent(type="text", text=block.text))
    if sum(len(b.text.encode()) for b in blocks) > rule.output_max_bytes:
        return failure("Upstream result exceeded output policy.")
    if not blocks:
        return failure("Upstream returned no permitted content; review output policy.")
    return types.CallToolResult(content=blocks)


def result_data(result):
    if result.structuredContent is not None:
        return structured(result)
    if len(result.content)==1 and isinstance(result.content[0],types.TextContent):
        try:
            return json.loads(result.content[0].text)
        except ValueError:
            pass
    return None


class Unsupported(ValueError):
    pass


def names(data):
    """The names in a provider's list: its keys, or each entry's key or name."""
    if isinstance(data, dict) and set(data) <= {"result", "results"}:
        data = next(iter(data.values()), None)
    if isinstance(data, dict):
        return set(data)
    if isinstance(data, list):
        return {e.get("key") or e.get("name") if isinstance(e, dict) else e for e in data} - {None}
    return set()


def empty_samples(data):
    """True when a metrics reply has sample lists and every sample is null."""
    found = []

    def walk(value, in_list=False):
        if isinstance(value, dict):
            for key, item in value.items():
                if key not in {"start", "end", "interval", "limit", "page", "rt"}:
                    walk(item, in_list)
        elif isinstance(value, list):
            for item in value:
                walk(item, True)
        elif in_list:
            found.append(value)

    walk(data)
    return bool(found) and all(v is None for v in found)


def explain(error):
    """Name the field that failed validation, without echoing supplied or upstream values."""
    # The upstream client's task groups wrap errors raised inside a session.
    while isinstance(error, BaseExceptionGroup) and len(error.exceptions) == 1:
        error = error.exceptions[0]
    if isinstance(error, ValueError) and str(error) == "fixed argument override":
        return " An argument that this server fixes was supplied; leave it out."
    if isinstance(error, Unsupported):
        return " " + str(error)
    if not isinstance(error, jsonschema.ValidationError):
        return ""
    where = "/".join(str(part) for part in error.absolute_path) or "arguments"
    if error.validator == "required":
        missing = [name for name in error.validator_value if isinstance(error.instance, dict) and name not in error.instance]
        return f" Missing required field(s) in {where}: {', '.join(missing)}."
    return f" Field {where} failed the '{error.validator}' rule."


# Secret values that can appear in free-text errors. Identifiers such as UUIDs and MACs are kept:
# an agent needs them to correct its request.
SECRET_TEXT = re.compile(
    r"(?i)((?:password|passphrase|secret|token|api[_-]?key|psk|authorization|cookie)[\"']?\s*[=:]\s*[\"']?"
    r"(?:(?:bearer|basic)\s+)?|bearer\s+|basic\s+"
    r"|(?:password|passphrase|psk)\s+(?!(?:is|was|for|of|field|must|should|required|missing|invalid|not|too)\b))"
    r"([^\s\"',;&}]+)")
OPAQUE = re.compile(r"[A-Za-z0-9+_=-]{32,}")
UUID_TEXT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)


def scrub(text):
    if "PRIVATE KEY-----" in text:
        return "[REDACTED]"
    text = SECRET_TEXT.sub(lambda m: m.group(1) + "[REDACTED]", text)
    return OPAQUE.sub(lambda m: m.group(0) if UUID_TEXT.fullmatch(m.group(0)) else "[REDACTED]", text)


def upstream_error(result):
    """The provider's own error, as fully as possible, so the caller can diagnose and correct."""
    text = ""
    if result.structuredContent is not None:
        text = json.dumps(redact(structured(result)))
    else:
        text = " ".join(block.text for block in result.content if isinstance(block, types.TextContent))
    if not text:
        return "Upstream reported failure without detail."
    return "Upstream reported failure: " + scrub(text)[:8000]


def secrets(value, secret=False):
    """Secret strings a caller supplied, so they are never echoed back under any field name."""
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in secrets(v, secret or bool(SENSITIVE.search(k)))]
    if isinstance(value, list):
        return [s for v in value for s in secrets(v, secret)]
    return [value] if secret and isinstance(value, str) and len(value) >= 6 else []


def hide(result, values):
    if not values:
        return result
    def clean(item):
        if isinstance(item, str):
            for value in values:
                item = item.replace(value, "[REDACTED]")
            return item
        if isinstance(item, dict):
            return {clean(k): clean(v) for k, v in item.items()}
        if isinstance(item, list):
            return [clean(v) for v in item]
        return item
    return types.CallToolResult(isError=result.isError, structuredContent=clean(result.structuredContent),
        content=[types.TextContent(type="text", text=clean(block.text)) for block in result.content])


CONFIRM_WITH_USER = ("STOP. Nothing has changed yet. Show the user the tool, the exact target (by name as well as ID), "
                     "these arguments and what will be lost or interrupted, then ask them to confirm. Call "
                     "connect__apply only after the user says yes to this plan. An earlier general instruction "
                     "is not confirmation.")


MISSING = object()


def rename(text, public):
    return re.sub(r"(?<![A-Za-z0-9_])(mist|unifi)_[a-z0-9_]+", lambda m: public.get(m.group(0), m.group(0)), text)


def describe(schema, public):
    if isinstance(schema, dict):
        return {k: rename(v, public) if k == "description" and isinstance(v, str) else describe(v, public)
                for k, v in schema.items()}
    return [describe(v, public) for v in schema] if isinstance(schema, list) else schema


def verified_fields(rule, merged, observed):
    """Live values of exactly the fields this write set."""
    data, out = result_data(observed), {}
    for out_path, in_path in rule.readback_expect.items():
        try:
            resolve(merged, in_path)
            out[out_path] = resolve(data, out_path)
        except ValueError:
            continue
    return out


def compact(value, limit=400):
    """Keep the small facts of a reply; name the bulky parts instead of repeating them."""
    if isinstance(value, dict):
        return {k: compact(v, limit) for k, v in value.items()}
    if isinstance(value, (list, str)) and len(canonical(value)) > limit:
        return f"[{len(value)} {'items' if isinstance(value, list) else 'characters'} omitted; use a read tool]"
    return [compact(v, limit) for v in value] if isinstance(value, list) else value


def brief(result, limit=1500):
    """A write with nothing to read back: the provider's reply without bulk. Reads give the detail."""
    data = result_data(result)
    if data is None:
        data = "".join(block.text for block in result.content)
    if len(canonical(data)) <= limit:
        return result
    reply = compact(data)
    if len(canonical(reply)) > limit:
        reply = {"reply_excerpt": canonical(reply)[:limit], "truncated": True}
    elif not isinstance(reply, dict):
        reply = {"reply": reply}
    return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(reply))], structuredContent=reply)


def exact_undo(backend, rule, merged, changes, prior, recipe):
    """(undo, reason there is none). Restoring a value must not leave behind a setting that was not there."""
    if prior is MISSING:
        return None, "No undo offered: the previous explicit settings could not be read."
    if prior is None:
        def fill(value):
            if isinstance(value, str) and value.startswith("$/"):
                return resolve(merged, value[1:])
            if isinstance(value, list):
                return [fill(v) for v in value]
            if isinstance(value, dict):
                return {k: fill(v) for k, v in value.items()}
            return value
        return {"tool": f"{backend.namespace}__{rule.restore_tool}", "arguments": fill(rule.restore_arguments)}, None
    added = sorted(pointer_parts(c["field"])[-1] for c in changes if pointer_parts(c["field"])[-1] not in prior)
    if added:
        return None, f"No exact undo: this write added {', '.join(added)} to an existing override, and it cannot remove single fields."
    return recipe, None


def lookup_path(data, path):
    try:
        return True, resolve(data, path)
    except ValueError:
        return False, None


def put_path(data, path, value):
    parts = pointer_parts(path)
    for part in parts[:-1]:
        data = data[int(part)] if isinstance(data, list) else data[part]
    data[parts[-1]] = value


def describe_changes(rule, merged, observed):
    """Before and after values for the fields this write sets and the provider can read back."""
    changes = []
    for out_path, in_path in rule.readback_expect.items():
        sets, wanted = lookup_path(merged, in_path)
        if not sets:
            continue
        known, before = lookup_path(observed, out_path) if observed is not None else (False, None)
        key = pointer_parts(in_path)[-1]
        change = {"field": in_path, "after": redact({key: wanted})[key]}
        if known:
            change["before"] = redact({pointer_parts(out_path)[-1]: before})[pointer_parts(out_path)[-1]]
        changes.append(change)
    return changes


def undo_recipe(name, rule, args, changes):
    """The call that would restore the previous values, only when every changed field is known."""
    restored = deepcopy(args)
    for change in changes:
        root = pointer_parts(change["field"])[0]
        if root in rule.fixed_arguments or "before" not in change or "[REDACTED]" in canonical(change["before"]):
            return None
        put_path(restored, change["field"], change["before"])
    return {"tool": name, "arguments": restored} if changes and restored != args else None


def failure(message: str):
    return types.CallToolResult(isError=True, content=[types.TextContent(type="text", text=message)])


@asynccontextmanager
async def upstream(backend: Backend, timeout: int):
    token = backend.token()
    headers = {**backend.headers, **({"Authorization": f"Bearer {token}"} if token else {})}
    async with httpx.AsyncClient(headers=headers, timeout=timeout, follow_redirects=False, trust_env=False) as http:
        async with streamable_http_client(backend.url, http_client=http) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session


async def all_tools(session):
    result = await session.list_tools()
    tools = list(result.tools)
    seen = set()
    while result.nextCursor:
        if result.nextCursor in seen or len(seen) >= 50:
            raise RuntimeError("Invalid upstream pagination")
        seen.add(result.nextCursor)
        result = await session.list_tools(cursor=result.nextCursor)
        tools.extend(result.tools)
    return tools


class Gateway:
    def __init__(self, configuration: Config, connector=upstream, ledger=None):
        self.config = configuration
        self.connector = connector
        self.ledger = ledger or Ledger(configuration.ledger_path)
        base = configuration.ledger_path
        self.approvals = Approvals(base if base == ":memory:" else f"{base}.approvals", self.ledger.clock)
        self.tasks = set()
        self.timings = deque(maxlen=2000)
        self.locks = {}
        self.paused = False
        self.routes = {f"{b.namespace}__{name}": (b, name, rule)
                       for b in configuration.backends for name, rule in b.tools.items()}

    def denial(self, name, rule, scopes, subject=None):
        """Why this caller cannot use a tool, or None when they can."""
        a = self.config.auth
        if a.read_scope not in scopes:
            return "missing_read_scope"
        grants = a.grants.get(subject)
        if grants is not None and not any(fnmatchcase(name, pattern) for pattern in grants):
            return "not_granted"
        if rule.risk == "read":
            return None
        if not self.config.writes_enabled or self.writes_off():
            return "writes_disabled"
        if a.write_scope not in scopes:
            return "missing_write_scope"
        if rule.risk == "destructive":
            if not self.config.destructive_enabled:
                return "destructive_disabled"
            if a.destructive_scope not in scopes:
                return "missing_destructive_scope"
        return None

    def refusal(self, name, route, scopes, subject):
        """Why a call was refused, without revealing tools this caller was never given."""
        reason = self.denial(name, route[2], scopes, subject) if route else None
        if reason and reason != "not_granted":
            return f"Tool not permitted: {reason}."
        suffix = name.rsplit("__", 1)[-1]
        similar = [other for other, (_, _, rule) in self.routes.items()
                   if other.rsplit("__", 1)[-1] == suffix and other != name and self.permitted(other, rule, scopes, subject)]
        hint = f" The same operation is available as: {', '.join(sorted(similar)[:5])}." if similar else ""
        return ("Tool not permitted: it is not in this server's current tool list. Refresh the tool list "
                "(reconnect the connector) if you saw it there." + hint)

    def writes_marker(self):
        path = self.config.ledger_path
        return None if path == ":memory:" else Path(f"{path}.writes-off")

    def writes_off(self):
        """An operator's switch, honoured by the service and the local tools alike."""
        marker = self.writes_marker()
        return self.paused or bool(marker and marker.exists())

    def set_writes_off(self, off):
        self.paused = off
        marker = self.writes_marker()
        if marker:
            if off:
                marker.touch(mode=0o644)
            else:
                marker.unlink(missing_ok=True)

    def needs_approval(self, name):
        return self.routes[name][2].risk != "read" and any(fnmatchcase(name, p) for p in self.config.approval_required)

    def planned(self, name):
        """A write that goes through connect__plan and connect__apply."""
        return self.routes[name][2].confirmation == "plan" or self.needs_approval(name)

    def permitted(self, name, rule, scopes, subject=None):
        return self.denial(name, rule, scopes, subject) is None

    @staticmethod
    def schema(tool, rule):
        local_schema(tool.inputSchema)
        schema = deepcopy(tool.inputSchema)
        if schema.get("type") != "object":
            raise ValueError("Only object input schemas supported")
        # The gateway injects fixed arguments; they are not client inputs.
        for key in rule.fixed_arguments:
            if key not in schema.get("properties", {}):
                raise ValueError("Configured fixed argument not advertised")
            schema.get("properties", {}).pop(key, None)
            schema["required"] = [x for x in schema.get("required", []) if x != key]
        forbidden = (rule.argument_schema or {}).get("not", {})
        for clause in [forbidden, *forbidden.get("anyOf", [])]:
            for key in clause.get("required", []) if len(clause.get("required", [])) == 1 else []:
                schema.get("properties", {}).pop(key, None)
        # Argument constraints are enforced again on every invocation.
        for key, values in rule.allowed_arguments.items():
            if key not in schema.get("properties", {}):
                raise ValueError("Configured constrained argument not advertised")
            prop = schema["properties"][key]
            # Advertise the effective choices, not the provider's list and the restriction side by side.
            if "enum" in prop and all(value in prop["enum"] for value in values):
                schema["properties"][key] = {**prop, "enum": list(values)}
            else:
                schema["properties"][key] = {"allOf": [prop, {"enum": values}]}
            schema["required"] = sorted(set(schema.get("required", []) + [key]))
        for key, text in rule.argument_descriptions.items():
            if key in schema.get("properties", {}):
                schema["properties"][key]["description"] = text
        schema["additionalProperties"] = False
        return schema

    @staticmethod
    def check_annotation(tool, rule):
        # Do not let a declared read tool contradict upstream's own annotations.
        if rule.schema_sha256 and fingerprint(tool) != rule.schema_sha256:
            return False
        if rule.risk == "read" and (not tool.annotations or tool.annotations.readOnlyHint is not True):
            return False
        return True

    async def list_tools(self, scopes, subject=None):
        result = self.control_tools(scopes, subject)
        for backend in self.config.backends:
            allowed = {name: rule for name, rule in backend.tools.items()
                       if self.permitted(f"{backend.namespace}__{name}", rule, scopes, subject)}
            if not allowed:
                continue
            try:
                async with asyncio.timeout(self.config.timeout_seconds):
                    async with self.connector(backend, self.config.timeout_seconds) as session:
                        found = await all_tools(session)
                catalog = {t.name: t for t in found}
                # 38: provider descriptions name their own tools; point them at the names exposed here.
                public = self.public_names(backend, scopes, subject)
                for name, rule in allowed.items():
                    tool = catalog.get(rule.upstream_tool or name)
                    if tool is None or not self.check_annotation(tool, rule) or (rule.risk != "read" and self.planned(f"{backend.namespace}__{name}")):
                        continue
                    try:
                        schema = self.schema(tool, rule)
                    except ValueError:
                        continue
                    result.append(types.Tool(name=f"{backend.namespace}__{name}",
                        description=rename(rule.description, public), inputSchema=describe(schema, public),
                        annotations=types.ToolAnnotations(readOnlyHint=rule.risk == "read",
                            destructiveHint=rule.risk != "read", idempotentHint=False, openWorldHint=True)))
            except Exception:
                LOG.warning("discovery_failed backend=%s", backend.namespace)
        return result

    def control_tools(self, scopes, subject=None):
        if self.config.auth.read_scope not in scopes:
            return []
        def spec(name, description, props, required, read):
            return types.Tool(name=name, description=description,
                inputSchema={"type":"object","properties":props,"required":required,"additionalProperties":False},
                annotations=types.ToolAnnotations(readOnlyHint=read, destructiveHint=not read,
                                                  idempotentHint=False, openWorldHint=True))
        string = {"type":"string"}
        args = {"type":"object"}
        result = [
            spec("connect__operation_status","Get your operation status",{"operation_id":string},["operation_id"],True),
            spec("connect__operations","List your last 50 operations",{},[],True),
            spec("connect__capabilities","List every configured tool, whether you can use it now and why not",{},[],True),
            spec("connect__reconcile","After a write ended as unknown or timed out: read live state and report whether "
                 "it shows the requested values. Never writes",{"operation_id":string,"tool":string,"arguments":args},
                 ["operation_id","tool","arguments"],True),
            spec("connect__metrics","Latency of recent calls by tool and stage",{},[],True),
        ]
        if any(r.correlate and self.permitted(n, r, scopes, subject) for n,(_,_,r) in self.routes.items()):
            result.append(spec("connect__find","Find a device or client by MAC, name or IP across all providers, with sources and disagreements",
                               {"query":{"type":"string","minLength":2,"maxLength":64}},["query"],True))
        if any(r.risk != "read" and self.planned(n) and self.permitted(n, r, scopes, subject)
               for n,(_,_,r) in self.routes.items()):
            result += [
                spec("connect__write_catalog","List permitted plan-required write tools and their argument schemas",{},[],True),
                spec("connect__plan","Validate and preview a write; no device changes",{"tool":string,"arguments":args},["tool","arguments"],False),
                spec("connect__apply","Apply an actor-bound one-shot plan using exactly the reviewed arguments",
                     {"operation_id":string,"tool":string,"arguments":args,"background":{"type":"boolean"},
                      "after":{**string,"description":"Apply only if this earlier operation succeeded"}},
                     ["operation_id","tool","arguments"],False),
            ]
        if any(self.needs_approval(n) and self.permitted(n, r, scopes, subject) for n,(_,_,r) in self.routes.items()):
            result += [
                spec("connect__approvals","Your requests waiting for, or decided by, an operator",{},[],True),
                spec("connect__revoke_approval","Withdraw your request before it runs",{"operation_id":string},["operation_id"],False),
            ]
        if any(r.risk != "read" and self.permitted(n, r, scopes, subject) for n,(_,_,r) in self.routes.items()):
            result += [
                spec("connect__schedule","Run one write later, for example to undo a test change or remove a test "
                     "resource after a while. Writes that need a plan need the reviewed operation_id",
                     {"tool":string,"arguments":args,"minutes":{"type":"integer","minimum":1,"maximum":10080},
                      "operation_id":string},["tool","arguments","minutes"],False),
                spec("connect__scheduled","List your scheduled writes and how they ended",{},[],True),
                spec("connect__cancel_scheduled","Cancel a scheduled write that has not started",{"id":string},["id"],False),
            ]
        result.append(spec("connect__targets",
            "Approved targets (instances, devices, ports) with stable IDs; pass target_id for its actions and arguments",
            {"query":{"type":"string","maxLength":64},"target_id":string},[],True))
        result.append(spec("connect__act",
            "Run one action on an approved target, under the same rules as the tool it stands for",
            {"target_id":string,"action":string,"arguments":args},["target_id","action"],False))
        if any(n.endswith("__get_port_stats") and self.permitted(n, r, scopes, subject) for n,(_,_,r) in self.routes.items()):
            result.append(spec("connect__wired_port",
                "Read-only evidence about one switch port: link, byte rates, LLDP, clients last seen there, "
                "configuration and pending devices, each with its source. sample_seconds takes a second rate reading",
                {"switch_mac":{"type":"string","pattern":"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$"},
                 "port":{"type":"integer","minimum":1,"maximum":128},
                 "sample_seconds":{"type":"integer","minimum":0,"maximum":10}},["switch_mac","port"],True))
        if any(n.endswith("__list_events") and self.permitted(n, r, scopes, subject) for n,(_,_,r) in self.routes.items()):
            result.append(spec("connect__wlan_history",
                "Who used a wireless network (WLAN ID or exact SSID) in the last hours: clients, finished sessions "
                "with duration, traffic and signal, roams by AP and band, and live AP counters. Controllers are "
                "reported separately; pass source to pick one",
                {"wlan":{"type":"string","minLength":1,"maxLength":64},"hours":{"type":"integer","minimum":1,"maximum":720},
                 "source":string,"offset":{"type":"integer","minimum":0},
                 "limit":{"type":"integer","minimum":1,"maximum":200}},["wlan"],True))
        return result

    async def capabilities(self, scopes, subject):
        """Configured tools with availability; asks each provider whether its contract still matches."""
        rows = []
        for backend in self.config.backends:
            catalog = None
            try:
                async with asyncio.timeout(self.config.timeout_seconds):
                    async with self.connector(backend, self.config.timeout_seconds) as session:
                        catalog = {t.name: t for t in await all_tools(session)}
            except Exception:
                LOG.warning("discovery_failed backend=%s", backend.namespace)
            for original, rule in backend.tools.items():
                name = f"{backend.namespace}__{original}"
                reason = self.denial(name, rule, scopes, subject)
                if reason == "not_granted":
                    continue  # do not describe tools this subject was never given
                if reason is None:
                    tool = None if catalog is None else catalog.get(rule.upstream_tool or original)
                    if catalog is None:
                        reason = "provider_unreachable"
                    elif tool is None:
                        reason = "not_advertised"
                    elif not self.check_annotation(tool, rule):
                        reason = "contract_changed_since_review"
                row = {"tool": name, "risk": rule.risk, "available": reason is None}
                if reason:
                    row["reason"] = reason
                elif rule.risk != "read":
                    row["confirmation"] = rule.confirmation
                    row["reversible_fields"] = sorted(rule.readback_expect.values())
                rows.append(row)
        return {"tools": rows}

    async def find(self, query, scopes, subject):
        found, sources, unavailable, stated = [], [], [], []
        for name, (_, _, rule) in self.routes.items():
            if not rule.correlate or not self.permitted(name, rule, scopes, subject):
                continue
            result = await self.execute(name, {}, scopes, subject)
            data = None if result.isError else result_data(result)
            if data is None:
                unavailable.append(name)
                continue
            sources.append(name)
            found += [{"source": name, **record} for record in correlate.records(data) if correlate.matches(record, query)]
            stated += [{"source": name, **link} for link in correlate.links(data)]
        now = time.time()
        found = [{**record, "freshness": correlate.freshness(record, now)} for record in found]
        macs = {correlate.normal_mac(record["mac"]) for record in found}
        near = [link for link in stated if link["mac"] in macs or link["parent"] in macs]
        return {"query": query, "observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "matches": found[:50], "truncated": len(found) > 50, "conflicts": correlate.conflicts(found) + correlate.link_conflicts(near),
                "duplicates": correlate.duplicates(found), "links": near[:100],
                "sources_read": sources, "sources_unavailable": unavailable}

    async def wired_port(self, switch, index, seconds, scopes, subject):
        switch = portview.mac(switch)

        async def read(name, args):
            if name not in self.routes:
                return "unsupported", None
            if not self.permitted(name, self.routes[name][2], scopes, subject):
                return "denied", None
            result = await self.execute(name, args, scopes, subject)
            data = None if result.isError else result_data(result)
            return ("unavailable", None) if data is None else ("ok", data)

        states = []
        for name in sorted(n for n in self.routes if n.endswith("__get_port_stats")):
            state, data = await read(name, {"mac_address": switch})
            states.append(state)
            port = portview.find_port(data, index) if state == "ok" else None
            if port:
                break
        else:
            return {"switch": switch, "port": index, "found": False, "sources": states or ["unsupported"],
                    "note": "No permitted controller reported this switch and port"}
        space = name.rsplit("__", 1)[0]
        began = time.time()
        samples = [portview.sample(port, began)]
        newer = None
        if seconds:
            await asyncio.sleep(seconds)  # the measurement interval, not a retry
            state, later = await read(name, {"mac_address": switch})
            again = portview.find_port(later, index) if state == "ok" else None
            if again:
                newer = again
                samples.append(portview.sample(again, time.time()))
        now = time.time()
        report = {"switch": switch, "port": index, "found": True, "observed_at": portview.stamp(now),
                  "status": portview.section("ok", name, **{k: port.get(k, "unknown") for k in portview.PORT_FIELDS}),
                  "rates": portview.section("ok", name, samples=samples),
                  "cumulative_counters": portview.counters(port, newer),
                  "spanning_tree": portview.section("unsupported")}
        last = port.get("last_connection")
        report["last_connection"] = portview.section("empty", name) if not last else portview.section(
            "ok", name, mac=last.get("mac"), ip=last.get("ip"), connected=last.get("connected"),
            **({"last_seen": portview.stamp(last["last_seen"])} if last.get("last_seen") else {}))
        source = f"{space}__get_lldp_neighbors"
        state, data = await read(source, {"mac_address": switch})
        report["lldp"] = portview.listed(portview.neighbours(data, index), source) if state == "ok" else portview.section(state, source)
        source = f"{space}__get_switch_ports"
        state, data = await read(source, {"mac_address": switch})
        report["configuration"] = {**portview.override(data, index), "source": source} if state == "ok" else portview.section(state, source)
        explicit = portview.raw_override(data, index) if state == "ok" else None
        source = f"{space}__list_networks"
        network_state, networks = await read(source, {})
        report["vlans"] = {**portview.vlans(explicit, portview.entries(networks, "networks")), "source": source} \
            if state == "ok" and network_state == "ok" else portview.section(network_state if state == "ok" else state, source)
        attached = []
        source = f"{space}__list_devices"
        state, data = await read(source, {})
        switches = portview.entries(data, "devices") if state == "ok" else []
        for device in portview.entries(data, "devices")[:40] if state == "ok" else []:
            if portview.mac(device.get("mac")) == switch:
                continue
            state_one, detail = await read(f"{space}__get_device_details", {"mac_address": device.get("mac")})
            body = (detail.get("device") or detail.get("details") or detail) if state_one == "ok" else {}
            uplink = body.get("uplink") or {}
            if portview.mac(uplink.get("uplink_mac")) == switch and uplink.get("uplink_remote_port") == index:
                attached.append({"mac": device.get("mac"), "name": device.get("name"),
                                 **portview.uplink_conflict(uplink, port.get("speed"))})
        report["adopted_devices_on_port"] = portview.listed(attached, source) if state == "ok" else portview.section(state, source)
        rows, seen_states, used = [], [], []
        for source in sorted(n for n in self.routes if n.endswith("__list_clients")):
            state, data = await read(source, {})
            if state == "ok" and not portview.places_clients(data):
                state = "unsupported"  # this provider does not say which port a client is on
            seen_states.append(state)
            if state == "ok":
                matched = portview.learned(data, switch, index, now)
                rows += matched
                used += [source] if matched else []
        report["learned_clients"] = portview.listed(rows, ", ".join(used) or None) if "ok" in seen_states else \
            portview.section(next((s for s in seen_states if s != "unsupported"), "unsupported"))
        report["dhcp_reservations"] = await self.reservations({r.get("mac") for r in rows}, read)
        address = next((d.get("ip") for d in switches if portview.mac(d.get("mac")) == switch), None)
        report.update(await self.monitored(address, index, read))
        source = f"{space}__list_devices"
        state, data = await read(source, {"status": "pending"})
        report["pending_devices"] = portview.listed(
            [{k: d.get(k) for k in ("mac", "model", "ip", "name")} for d in portview.entries(data, "devices")],
            source) if state == "ok" else portview.section(state, source)
        report["note"] = "Empty sections and absent LLDP do not show that nothing is connected"
        return report

    async def wlan_history(self, args, scopes, subject):
        wanted, hours = args["wlan"], args.get("hours", 24)
        spaces = sorted(n.rsplit("__", 1)[0] for n, (_, _, rule) in self.routes.items()
                        if n.endswith("__list_events") and self.permitted(n, rule, scopes, subject))
        if args.get("source"):
            spaces = [s for s in spaces if s == args["source"]]

        async def read(name, arguments):
            if name not in self.routes:
                return "unsupported", None
            if not self.permitted(name, self.routes[name][2], scopes, subject):
                return "denied", None
            result = await self.execute(name, arguments, scopes, subject, max_bytes=8_000_000)
            data = None if result.isError else result_data(result)
            return ("unavailable", None) if data is None else ("ok", data)

        found, absent = [], []
        for space in spaces:
            state, log = await read(f"{space}__list_events", {"hours": hours, "limit": 1000})
            events = log.get("events") if state == "ok" and isinstance(log, dict) else None
            if not isinstance(events, list):
                found.append({"source": space, "history": "unavailable" if state == "ok" else state})
                continue
            state, data = await read(f"{space}__list_wlans", {})
            wlans = [w for w in portview.entries(data, "wlans") if isinstance(w, dict)
                     and wanted in (w.get("_id"), w.get("id"), w.get("name"))] if state == "ok" else []
            report = wlanhistory.history(events, wanted, args.get("offset", 0), args.get("limit", 50))
            if not wlans and not report["clients_total"]:
                absent.append(space)
                continue
            ids = {w.get("_id") or w.get("id") for w in wlans} - {None}
            # Radio counters may come from a different provider for the same controller than the log.
            # WLAN IDs are unique to a controller, so matching on them cannot mix sites.
            aps, state = [], "unsupported"
            for source in sorted(n for n in self.routes if n.endswith("__list_devices")) if ids else []:
                state_one, data = await read(source, {"device_type": "ap", "include_details": True, "summary": False})
                aps = wlanhistory.live(portview.entries(data, "devices"), ids) if state_one == "ok" else []
                state = "ok" if state_one == "ok" else state
                if aps:
                    break
            times = [e.get("timestamp") for e in events if isinstance(e.get("timestamp"), (int, float))]
            complete = log.get("window_fully_read") is True and log.get("more_available") is False
            found.append({"source": space, "configured": [{"id": w.get("_id") or w.get("id"), "name": w.get("name"),
                                                           "enabled": w.get("enabled")} for w in wlans],
                          "window_hours": hours, "window_complete": complete,
                          "log_read_back_to": wlanhistory.stamp(min(times, default=None)),
                          **report, "live_access_points": aps,
                          "live_access_points_state": "ok" if aps else "none_reported" if state == "ok" else "unavailable"})
        return {"wlan": wanted, "sources": found, "not_found_in": absent, "notes": wlanhistory.NOTES,
                **({} if spaces else {"note": "No permitted controller offers an event log"})}

    def public_names(self, backend, scopes, subject):
        """Provider names a description may mention, as the names this caller can use."""
        found = {}
        for name, (_, original, rule) in self.routes.items():
            if self.permitted(name, rule, scopes, subject):
                upstream = rule.upstream_tool or original
                found.setdefault(upstream, name)
                # A provider may refer to a sibling by its own prefix even when the rule does not.
                prefix = backend.namespace.split("_")[0] + "_"
                found.setdefault(upstream if upstream.startswith(prefix) else prefix + upstream, name)
        found.update({rule.upstream_tool or n: f"{backend.namespace}__{n}" for n, rule in backend.tools.items()})
        return found

    async def target_list(self, args, scopes, subject):
        """Targets this caller has at least one grant on. Ungranted ones are not described at all."""
        found = targets.inventory(self.config.backends)
        wanted = args.get("target_id")
        if wanted and wanted not in found:
            return failure("Unknown target.")
        out = []
        for key, entry in found.items():
            if wanted and key != wanted:
                continue
            actions = []
            for action, name in entry["actions"].items():
                rule = self.routes[name][2]
                reason = self.denial(name, rule, scopes, subject)
                if reason != "not_granted":
                    actions.append({"action": action, "risk": rule.risk, "available": reason is None,
                                    "needs_plan": rule.risk != "read" and rule.confirmation == "plan",
                                    **({"reason": reason} if reason else {})})
            if not actions:
                continue
            text = canonical([entry["label"], entry["identity"], [a["action"] for a in actions]]).lower()
            if args.get("query", "").lower() not in text:
                continue
            row = {"target_id": key, "instance": entry["instance"], "label": entry["label"], "identity": entry["identity"]}
            if wanted:
                for action in actions:
                    action.update(await self.action_schema(entry["actions"][action["action"]]) if action["available"] else {})
                row["actions"] = actions
            else:
                row["actions"] = len(actions)
            out.append(row)
        if wanted and not out:
            return failure("Unknown target.")
        return {"targets": out[:200], "truncated": len(out) > 200}

    async def action_schema(self, name):
        backend, original, rule = self.routes[name]
        try:
            async with asyncio.timeout(self.config.timeout_seconds):
                async with self.connector(backend, self.config.timeout_seconds) as session:
                    tool = await self.lookup(session, original, rule)
                    return {"description": rule.description, "arguments": self.schema(tool, rule)}
        except Exception:
            return {"available": False, "reason": "provider_unreachable_or_changed"}

    async def act(self, args, scopes, subject):
        entry = targets.inventory(self.config.backends).get(args["target_id"])
        name = entry and entry["actions"].get(args["action"])
        # The same answer for an unknown target, an unknown action and one never granted.
        if not name or self.denial(name, self.routes[name][2], scopes, subject) == "not_granted":
            return failure("Unknown target or action.")
        return await self.call(name, args.get("arguments", {}), scopes, subject)

    async def monitored(self, address, index, read):
        """Forwarding, ARP and LLDP evidence for one port from the monitoring system."""
        def every(state, note=None):
            extra = {"note": note} if note else {}
            return {k: portview.section(state, **extra) for k in ("forwarding_table", "arp_table", "monitored_neighbours")}

        source = next((n for n in sorted(self.routes) if n.endswith("__device_ports")), None)
        if not source:
            return every("unsupported")
        space = source.rsplit("__", 1)[0]
        if not address:
            return every("unknown", "The controller reported no management address for this switch")
        state, data = await read(source, {"hostname": address, "columns": "port_id,ifName,ifIndex", "limit": 200})
        if state != "ok":
            return every(state)
        port = portview.monitored_port(data, index)
        if not port:
            return every("unsupported", "The monitoring system has no single matching port for this switch")
        out = {}
        state, data = await read(f"{space}__port_fdb", {"port_id": port["port_id"], "limit": 100})
        macs = {}
        for row in portview.entries(data, "macs") if state == "ok" else []:
            found = portview.colon_mac(row.get("mac_address"))
            if found:
                macs[found] = max(str(row.get("updated_at") or ""), macs.get(found, ""))
        out["forwarding_table"] = portview.listed([{"mac": m, "updated_at": t or "unknown"} for m, t in sorted(macs.items())][:50],
                                                  f"{space}__port_fdb") if state == "ok" else portview.section(state)
        addresses, states = [], []
        for found in sorted(macs)[:10]:  # an uplink can hold hundreds; this view is about an edge port
            state_one, data = await read(f"{space}__arp_search", {"query": found})
            states.append(state_one)
            addresses += sorted({(found, r.get("ipv4_address")) for r in portview.entries(data, "arp")}) if state_one == "ok" else []
        out["arp_table"] = portview.listed([{"mac": m, "address": a} for m, a in dict.fromkeys(addresses)], f"{space}__arp_search") \
            if "ok" in states else portview.section("empty" if not states else states[0])
        state, data = await read(f"{space}__device_links", {"hostname": address, "limit": 200})
        out["monitored_neighbours"] = portview.listed(
            [{k: r.get(k) for k in ("protocol", "remote_hostname", "remote_port", "active")}
             for r in portview.entries(data, "links") if r.get("local_port_id") == port["port_id"]],
            f"{space}__device_links") if state == "ok" else portview.section(state)
        return out

    async def reservations(self, macs, read):
        """Fixed addresses set for the clients on a port. A reservation is not evidence of a DHCP request."""
        wanted = {portview.mac(m) for m in macs if m}
        states, found = [], []
        for source in sorted(n for n in self.routes if n.endswith("__list_dhcp_leases")):
            state, data = await read(source, {})
            rows = [r for r in portview.entries(data, "leases") if isinstance(r, dict)] if state == "ok" else []
            if state == "ok" and rows and not any("fixed_ip" in r for r in rows):
                state = "unsupported"
            states.append(state)
            found += [{"mac": r["mac"], "address": r["fixed_ip"], "source": source} for r in rows
                      if r.get("use_fixedip") and r.get("fixed_ip") and portview.mac(r.get("mac")) in wanted]
        if "ok" not in states:
            return portview.section(next((s for s in states if s != "unsupported"), "unsupported"))
        return portview.listed(found, None)

    async def write_catalog(self, scopes, subject=None):
        catalog = []
        for name, (backend, original, rule) in self.routes.items():
            if rule.risk == "read" or not self.planned(name) or not self.permitted(name, rule, scopes, subject):
                continue
            try:
                async with asyncio.timeout(self.config.timeout_seconds):
                    async with self.connector(backend,self.config.timeout_seconds) as session:
                        tool = await self.lookup(session, original, rule)
                        public = self.public_names(backend, scopes, subject)
                        catalog.append({"name":name,"description":rename(rule.description, public),
                                        "inputSchema":describe(self.schema(tool,rule), public)})
            except Exception:
                LOG.warning("catalog_unavailable tool=%s",name)
        return {"tools":catalog}

    async def lookup(self, session, original, rule):
        upstream_name = rule.upstream_tool or original
        tool = next((t for t in await all_tools(session) if t.name == upstream_name), None)
        if tool is None or not self.check_annotation(tool, rule):
            raise ValueError("tool or fingerprint mismatch")
        return tool

    def validate(self, tool, rule, args):
        if not isinstance(args, dict) or set(args) & rule.fixed_arguments.keys():
            raise ValueError("fixed argument override")
        jsonschema.validate(args, self.schema(tool, rule))
        merged = {**args, **rule.fixed_arguments}
        jsonschema.validate(merged, tool.inputSchema)
        check_nested(merged, rule.nested_allowlist)
        if rule.argument_schema is not None:
            jsonschema.validate(merged,rule.argument_schema)
        return merged

    def binding(self, name, rule, args, baseline=None):
        value = {"name":name,"rule":rule.model_dump(mode="json"),"args":args}
        if baseline is not None:
            value["baseline"] = baseline
        return self.ledger.binding(value)

    async def plan(self, name, args, scopes, subject):
        route = self.routes.get(name)
        if not route or route[2].risk == "read" or not self.planned(name) or not self.permitted(name,route[2],scopes,subject):
            return failure("Write plan not permitted.")
        backend, original, rule = route
        try:
            async with asyncio.timeout(self.config.timeout_seconds):
                async with self.connector(backend,self.config.timeout_seconds) as session:
                    merged = self.validate(await self.lookup(session,original,rule),rule,args)
                    changes = await self.current(session,backend,rule,merged)
            op = self.ledger.create(subject,name,self.binding(name,rule,args,changes),self.config.plan_ttl_seconds)
            plan = {"operation_id":op,"tool":name,"expires_in_seconds":self.config.plan_ttl_seconds,
                    "arguments":redact(merged),"risk":rule.risk,"status":"planned",
                    "next_step":CONFIRM_WITH_USER}
            if changes is not None:
                plan["changes"] = changes
            return plan
        except Exception as error:
            return failure("Plan rejected: schema, scope or target validation failed." + explain(error))

    async def apply(self, op, name, args, scopes, subject, background=False, approved=False):
        route = self.routes.get(name)
        if not route or route[2].risk == "read" or not self.planned(name) or not self.permitted(name,route[2],scopes,subject):
            return failure("Write not permitted.")
        if background and len(self.tasks) >= self.config.max_background_operations:
            return failure("Background capacity exhausted; the plan was not consumed.")
        backend, original, rule = route
        baseline = None
        if rule.readback_expect:
            # The plan is bound to what the device showed then; a later change voids it.
            try:
                async with asyncio.timeout(self.config.timeout_seconds):
                    async with self.connector(backend,self.config.timeout_seconds) as session:
                        merged = self.validate(await self.lookup(session,original,rule),rule,args)
                        baseline = await self.current(session,backend,rule,merged)
            except Exception:
                return failure("Could not read current state; the plan was not consumed.")
        if self.needs_approval(name) and subject != self.operator and not approved:
            return self.request_approval(op, name, args, scopes, subject, baseline)
        if not self.ledger.claim(op,subject,name,self.binding(name,rule,args,baseline)):
            return failure("Plan expired, already used, differs from reviewed arguments, belongs to another actor, or the device changed since it was planned.")
        if background:
            task = asyncio.create_task(self.execute(name,args,scopes,subject,op),name="connect-operation")
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
            return {"operation_id":op,"status":"running"}
        return await self.settle(op,name,args,scopes,subject)

    # The person at the gateway host. Their own apply is the approval; no hosted caller has this identity.
    operator = "local-operator"

    def request_approval(self, op, name, args, scopes, subject, baseline):
        existing = self.approvals.get(op)
        if existing and existing["requester"] == self.ledger.actor(subject):
            return self.approval_status(existing)
        binding = self.binding(name, self.routes[name][2], args, baseline)
        seconds = self.config.approval_ttl_seconds
        if not self.ledger.hold(op, subject, name, binding, self.ledger.clock() + seconds):
            return failure("Plan expired, already used, differs from reviewed arguments, belongs to another actor, or the device changed since it was planned.")
        plan = {"tool": name, "risk": self.routes[name][2].risk, "arguments": redact(args)}
        if baseline is not None:
            plan["changes"] = baseline
        self.approvals.add(op, self.ledger.actor(subject), subject, scopes, name, args, plan, binding,
                           self.ledger.clock() + seconds)
        return self.approval_status(self.approvals.get(op))

    def approval_status(self, request):
        answer = {"operation_id": request["id"], "approval": request["state"], "note": request["note"]}
        if request["state"] == "pending":
            answer["next_step"] = ("The operator has to approve this (they are asked directly, or use the console). It then runs by itself; "
                                   "do not send it again. Check it with connect__operation_status.")
        return answer

    def decide(self, request_id, approve, scopes, approver):
        """Operator surfaces only: no MCP tool reaches this."""
        request = self.approvals.get(request_id)
        route = request and self.routes.get(request["tool"])
        if not route:
            return {"error": "no such request"}
        if self.ledger.actor(approver) == request["requester"]:
            return {"error": "a requester cannot approve their own request"}
        if not self.permitted(request["tool"], route[2], scopes, approver):
            return {"error": "you are not permitted to use this tool, so you cannot release it"}
        if not self.approvals.move(request_id, "approved" if approve else "rejected", ("pending",), approver, live=True):
            return {"error": f"not pending: {self.approvals.get(request_id)['state']}"}
        return {"operation_id": request_id, "approval": "approved" if approve else "rejected"}

    async def run_approved(self):
        """Dispatch what an operator released, rechecking policy and current state."""
        for job in self.approvals.take_approved():
            try:
                result = await self.apply(job["id"], job["tool"], json.loads(job["arguments"]),
                                          json.loads(job["scopes"]), job["subject"], approved=True)
                record = self.ledger.get(job["id"], job["subject"])
                state = record["state"] if record else "failed"
                if state == "running":
                    state, note = "unknown", "Still running; inspect live state"
                elif state not in ("succeeded", "failed", "unknown"):
                    state, note = "failed", " ".join(getattr(b, "text", "") for b in result.content)
                else:
                    note = record["note"]
                self.approvals.move(job["id"], state, ("dispatched",), "service", note)
            except Exception:
                self.approvals.move(job["id"], "unknown", ("dispatched",), "service", "Outcome unknown; inspect live state")

    async def settle(self, op, name, args, scopes, subject):
        """Run a recorded write as its own task, so a client that gives up does not interrupt it."""
        task = asyncio.create_task(self.execute(name,args,scopes,subject,op),name="connect-operation")
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        done, _ = await asyncio.wait({task}, timeout=self.config.write_wait_seconds)
        if done:
            return task.result()
        status = {"operation_id":op,"status":"running","note":"Still in progress. Do not send it again; "
                  "call connect__operation_status, then connect__reconcile if it ends as unknown."}
        return types.CallToolResult(content=[types.TextContent(type="text",text=json.dumps(status))],
                                    structuredContent={"operation":status})

    def schedule(self, args, scopes, subject):
        name, route = args["tool"], self.routes.get(args["tool"])
        if not route or route[2].risk == "read" or not self.permitted(name, route[2], scopes, subject):
            return failure("Write not permitted.")
        plan = None
        if self.planned(name):
            plan = args.get("operation_id")
            record = plan and self.ledger.get(plan, subject)
            if not record or record["tool"] != name or record["state"] != "planned":
                return failure("This write needs a plan first: call connect__plan, confirm with the user, then pass its operation_id.")
        due = self.ledger.clock() + args["minutes"] * 60
        job = self.ledger.schedule(subject, scopes, name, args["arguments"], plan, due)
        return {"id": job, "tool": name, "due_in_minutes": args["minutes"],
                "note": "Runs once, under the permissions then in force. Cancel with connect__cancel_scheduled."}

    async def run_due(self):
        for job in self.ledger.take_due():
            scopes, subject, args = json.loads(job["scopes"]), job["subject"], json.loads(job["arguments"])
            try:
                if job["plan"]:
                    result = await self.apply(job["plan"], job["tool"], args, scopes, subject)
                else:
                    result = await self.call(job["tool"], args, scopes, subject)
                text = "".join(block.text for block in result.content)
                self.ledger.finish_scheduled(job["id"], "failed" if result.isError else "done", text)
            except Exception:
                self.ledger.finish_scheduled(job["id"], "failed", "Outcome unknown; inspect live state")

    async def scheduler(self):
        """The service's own timer for scheduled writes and released approvals."""
        self.approvals.interrupted()
        while True:
            await self.run_approved()
            await self.run_due()
            await asyncio.sleep(2)

    async def reconcile(self, op, name, args, scopes, subject):
        """Read live state for an uncertain write. It never writes."""
        record = self.ledger.get(op, subject)
        route = self.routes.get(name)
        if not record or record["tool"] != name or not route or not self.permitted(name, route[2], scopes, subject):
            return failure("No such operation for that tool.")
        backend, original, rule = route
        answer = {"operation_id":op,"recorded_status":record["state"],"note":record["note"],"requested_state_observed":None}
        if record["state"] != "running" and rule.readback_expect:
            async with asyncio.timeout(self.config.timeout_seconds):
                async with self.connector(backend,self.config.timeout_seconds) as session:
                    merged = self.validate(await self.lookup(session,original,rule),rule,args)
                    observed = await self.readback(session,backend,rule,merged)
            answer["requested_state_observed"] = bool(observed and observed[1])
            answer["meaning"] = ("Live state matches the arguments given. That does not prove this operation applied it."
                                 if answer["requested_state_observed"] else
                                 "Live state does not show the requested values. Inspect it before writing again.")
        return answer

    async def call(self, name, args, scopes, subject):
        if not subject or self.config.auth.read_scope not in scopes:
            return failure("Authentication required.")
        if name.startswith("connect__"):
            allowed = {t.name:t for t in self.control_tools(scopes, subject)}
            try:
                jsonschema.validate(args,allowed[name].inputSchema)
                if name == "connect__operation_status":
                    record = self.ledger.get(args["operation_id"],subject)
                    waiting = record and self.approvals.get(record["id"])
                    if waiting:
                        record["approval"] = waiting["state"]
                        record["approval_note"] = waiting["note"]
                    return record or failure("Operation not found.")
                if name == "connect__approvals":
                    return {"requests": self.approvals.listing(self.ledger.actor(subject))}
                if name == "connect__revoke_approval":
                    request = self.approvals.get(args["operation_id"])
                    mine = request and request["requester"] == self.ledger.actor(subject)
                    return {"revoked": bool(mine) and self.approvals.move(
                        args["operation_id"], "revoked", ("pending", "approved"), self.ledger.actor(subject))}
                if name == "connect__operations":
                    return {"operations":self.ledger.list(subject)}
                if name == "connect__write_catalog":
                    return await self.write_catalog(scopes, subject)
                if name == "connect__find":
                    return await self.find(args["query"],scopes,subject)
                if name == "connect__targets":
                    return await self.target_list(args, scopes, subject)
                if name == "connect__act":
                    return await self.act(args, scopes, subject)
                if name == "connect__wired_port":
                    return await self.wired_port(args["switch_mac"], args["port"], args.get("sample_seconds", 0), scopes, subject)
                if name == "connect__wlan_history":
                    return await self.wlan_history(args, scopes, subject)
                if name == "connect__reconcile":
                    return await self.reconcile(args["operation_id"],args["tool"],args["arguments"],scopes,subject)
                if name == "connect__metrics":
                    return self.metrics()
                if name == "connect__capabilities":
                    return await self.capabilities(scopes, subject)
                if name == "connect__plan":
                    return await self.plan(args["tool"],args["arguments"],scopes,subject)
                if name == "connect__schedule":
                    return self.schedule(args, scopes, subject)
                if name == "connect__scheduled":
                    return {"scheduled": self.ledger.scheduled(subject)}
                if name == "connect__cancel_scheduled":
                    return {"cancelled": self.ledger.cancel_scheduled(args["id"], subject)}
                if name == "connect__apply":
                    if args.get("after"):
                        first = self.ledger.get(args["after"],subject)
                        if not first or first["state"] != "succeeded":
                            return failure("The operation this depends on has not succeeded; the plan was not consumed.")
                    return await self.apply(args["operation_id"],args["tool"],args["arguments"],scopes,subject,args.get("background",False))
            except Exception:
                return failure("Control operation rejected.")
        route = self.routes.get(name)
        if not route or not self.permitted(name, route[2], scopes, subject):
            LOG.warning("denied tool=%s", name if route else "unlisted")
            return failure(self.refusal(name, route, scopes, subject))
        rule = route[2]
        if rule.risk != "read" and self.planned(name):
            return failure("Use connect__plan and connect__apply for this write.")
        op = None
        if rule.risk != "read":
            if len(self.tasks) >= self.config.max_running_writes:
                return failure("Too many writes are running; nothing was sent. Retry when one finishes.")
            binding = self.binding(name,rule,args)
            if self.ledger.unresolved(subject,binding):
                return failure("An identical write is running or has an unknown outcome. Read live state before retrying.")
            op = self.ledger.create(subject,name,binding,self.config.plan_ttl_seconds,state="running")
            return await self.settle(op,name,args,scopes,subject)
        return await self.execute(name,args,scopes,subject,op)

    def target_lock(self, name, args):
        backend, _, rule = self.routes[name]
        if rule.risk == "read":
            return contextlib.nullcontext()
        keys = {k: v for k, v in {**args, **rule.fixed_arguments}.items()
                if isinstance(v, str) and re.search(r"(^|_)(id|mac|vmid|node|mac_address|device_mac)$", k)}
        key = (backend.namespace, canonical(keys))
        return self.locks.setdefault(key, asyncio.Lock())

    async def execute(self,name,args,scopes,subject,op=None,max_bytes=None):
        backend, original, rule = self.routes[name]
        if max_bytes:  # a composite view reads more than it returns
            rule = rule.model_copy(update={"output_max_bytes": max_bytes})
        sent = False
        changes = None
        state, note = "failed", "Validation rejected before dispatch"
        result = failure(note)
        LOG.info("started tool=%s risk=%s actor=%s operation=%s",name,rule.risk,self.ledger.actor(subject)[:16],op)
        began = mark = time.monotonic()
        stages = {}

        def stage(label):
            nonlocal mark
            now = time.monotonic()
            stages[label] = round((now - mark) * 1000)
            mark = now

        prior = MISSING
        try:
            if not self.permitted(name,rule,scopes,subject):
                raise ValueError("permission revoked")
            # The deadline starts once this write holds its device, not while it queues.
            async with self.target_lock(name, args), asyncio.timeout(self.config.timeout_seconds):
                stage("queue")
                async with self.connector(backend,self.config.timeout_seconds) as session:
                    stage("connect")
                    tool = await self.lookup(session,original,rule)
                    stage("discover")
                    merged = self.validate(tool,rule,args)
                    if rule.choices_tool:
                        await self.check_choice(session,backend,rule,merged)
                    if rule.radio_tool:
                        await self.check_radio(session,backend,rule,merged)
                    if rule.preview_arguments:
                        preview_args = {**merged, **rule.preview_arguments}
                        jsonschema.validate(preview_args,tool.inputSchema)
                        preview = await session.call_tool(tool.name,preview_args)
                        data = result_data(preview)
                        if preview.isError or not matches(data,rule.preview_expect):
                            raise ValueError("upstream preview refused")
                        if rule.preview_token_path:
                            merged[rule.preview_token_argument] = resolve(data,rule.preview_token_path)
                            jsonschema.validate(merged,tool.inputSchema)
                    if op:
                        changes = await self.current(session,backend,rule,merged)
                        if rule.prior_tool:
                            prior = await self.prior(session,backend,rule,merged)
                        stage("prepare")
                    sent = True
                    raw = await session.call_tool(tool.name,merged)
                    stage("dispatch")
                    if rule.confirm_tool and not raw.isError:
                        raw = await self.confirm(session,rule,result_data(raw)) or raw
                    if not raw.isError and rule.success_expect and not matches(result_data(raw),rule.success_expect):
                        raw = types.CallToolResult(isError=True, content=raw.content,
                                                   structuredContent=raw.structuredContent)
                    data = result_data(raw)
                    if isinstance(data,dict) and (data.get("success") is False or data.get("error") is True):
                        raw = types.CallToolResult(isError=True, content=raw.content,
                                                   structuredContent=raw.structuredContent)
                    result = hide(sanitize(raw,rule),secrets(merged))
                    if rule.client_attachment and not result.isError and merged.get("summary") is not False:
                        full = await session.call_tool(tool.name,{**merged,"summary":False})
                        result = with_attachment(result, sanitize(full,rule))
                    if rule.choices_tool and not result.isError and empty_samples(result_data(result)):
                        result = types.CallToolResult(content=result.content + [types.TextContent(type="text",
                            text="The name is supported; there are no samples for this interval.")],
                            structuredContent=result.structuredContent)
                    state = "succeeded" if not result.isError else "unknown" if op else "failed"
                    note = "Upstream returned success" if state == "succeeded" else "Upstream outcome not established"
                    # A provider that declined before changing anything must not block the next attempt.
                    declined = result.isError and any(getattr(c, "text", "").startswith(MARK) for c in raw.content)
                    if declined:
                        state, note = "failed", raw.content[0].text
                    if op and rule.readback_tool and not declined:
                        observed = await self.readback(session,backend,rule,merged)
                        stage("readback")
                        if state != "succeeded":
                            # 37: say what the device shows without claiming this write did it.
                            if observed is not None and observed[1]:
                                note += ". Readback shows the requested values, which does not prove this write applied them"
                        elif observed is None:
                            state,note = "unknown","Write returned success; readback not established"
                        else:
                            compared = observed[1]
                            note = "Write returned success; readback matched" if compared else "Write returned success; readback retrieved"
                            # 39: only the fields this write set, not the whole object.
                            verified = {"verified": verified_fields(rule, merged, observed[0]),
                                        "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                            if rule.readback_arguments_from:
                                verified["target"] = {k: resolve(merged, p) for k, p in rule.readback_arguments_from.items()}
                            result = types.CallToolResult(content=[types.TextContent(type="text",text=json.dumps(verified))],
                                                          structuredContent=verified)
                    elif op and state == "succeeded":
                        result = brief(result)
        except asyncio.CancelledError:
            state,note = ("unknown","Interrupted after dispatch; inspect state") if sent else ("failed","Cancelled before dispatch")
            raise
        except Exception as error:
            state,note = ("unknown","Dispatch outcome unknown; inspect state before retry") if sent else ("failed","Validation or connection failed before dispatch." + explain(error))
            result = failure(note)
        finally:
            if op:
                self.ledger.finish(op,state,note)
            total = round((time.monotonic() - began) * 1000)
            self.timings.append((name, state, total, stages))
            LOG.info("completed tool=%s state=%s operation=%s ms=%s stages=%s",name,state,op,total,
                     ",".join(f"{k}:{v}" for k, v in stages.items()))
        if op:
            status = {"operation_id":op,"status":state,"note":note}
            if changes and sent:
                status["changes"] = changes
                if changes and all("before" in c and c["before"] == c["after"] for c in changes):
                    status["no_change"] = "The requested values were already present before this write."
                undo = undo_recipe(name,rule,args,changes)
                if rule.prior_tool:
                    undo, why = exact_undo(backend,rule,merged,changes,prior,undo)
                    if why:
                        status["undo_note"] = why
                if undo:
                    status["undo"] = undo
            return types.CallToolResult(isError=state!="succeeded",
                 content=[types.TextContent(type="text",text=json.dumps(status))]+result.content,
                 structuredContent={"operation":status,"result":result.structuredContent})
        return result

    async def prior(self,session,backend,rule,merged):
        """The explicit setting that existed before a write: a dict, None if there was none, or MISSING."""
        try:
            reader = backend.tools[rule.prior_tool]
            tool = await self.lookup(session,rule.prior_tool,reader)
            args = {key: resolve(merged,path) for key, path in rule.prior_arguments_from.items()}
            reply = await session.call_tool(tool.name,self.validate(tool,reader,args))
            if reply.isError:
                return MISSING
            items = resolve(result_data(reply),rule.prior_items)
            wanted = {field: resolve(merged,path) for field, path in rule.prior_select.items()}
            found = [i for i in items if all(i.get(k) == v for k, v in wanted.items())]
            return MISSING if len(found) > 1 else found[0] if found else None
        except Exception:
            return MISSING

    async def check_choice(self,session,backend,rule,merged):
        try:
            wanted = resolve(merged,rule.choices_argument)
            reader = backend.tools[rule.choices_tool]
            tool = await self.lookup(session,rule.choices_tool,reader)
            reply = await session.call_tool(tool.name,self.validate(tool,reader,dict(rule.choices_arguments)))
            known = names(None if reply.isError else result_data(reply))
        except Exception:
            return  # the list is a convenience; the provider still judges the request
        unknown = [w for w in str(wanted).split(",") if known and w not in known]
        if unknown:
            close = difflib.get_close_matches(unknown[0], sorted(known), n=5, cutoff=0.4)
            raise Unsupported(f"Unsupported name {unknown[0]!r}." + (f" Close matches: {', '.join(close)}." if close else
                              " List the supported names with the constants tool."))

    async def check_radio(self,session,backend,rule,merged):
        try:
            reader = backend.tools[rule.radio_tool]
            tool = await self.lookup(session,rule.radio_tool,reader)
            reply = await session.call_tool(tool.name,self.validate(tool,reader,{"mac_address":merged["mac_address"]}))
            data = {} if reply.isError else result_data(reply)
            radios = {r["radio"]: r for r in data["radios"]}
        except Exception:
            return  # without the list the provider still judges the request
        radio = radios.get(merged.get("radio"))
        if radios and radio is None:
            raise Unsupported(f"This {data.get('model','AP')} has no {merged.get('radio')!r} radio. It has: {', '.join(sorted(radios))}.")
        power = merged.get("tx_power")
        if radio and power is not None and radio.get("min_txpower") is not None and radio.get("max_txpower") is not None:
            if not radio["min_txpower"] <= power <= radio["max_txpower"]:
                raise Unsupported(f"Power {power} dBm is outside this radio's range of "
                                  f"{radio['min_txpower']} to {radio['max_txpower']} dBm.")

    def metrics(self):
        """Latency of recent calls in this process, by tool and stage. No arguments or replies are kept."""
        def spread(values):
            values = sorted(values)
            return {"count": len(values), "p50_ms": values[(len(values) - 1) // 2],
                    "p95_ms": values[min(len(values) - 1, int(len(values) * 0.95))], "max_ms": values[-1]}
        tools, stages = {}, {}
        for name, state, total, parts in self.timings:
            tools.setdefault(name, []).append(total)
            for label, value in parts.items():
                stages.setdefault(label, []).append(value)
        return {"samples": len(self.timings), "stages": {k: spread(v) for k, v in stages.items()},
                "slowest_tools": dict(sorted(((n, spread(v)) for n, v in tools.items()),
                                             key=lambda item: -item[1]["p95_ms"])[:20])}

    async def confirm(self,session,rule,pending):
        tool = next((t for t in await all_tools(session) if t.name == rule.confirm_tool), None)
        if tool is None or fingerprint(tool) != rule.confirm_schema_sha256:
            raise ValueError("confirm tool or fingerprint mismatch")
        if not isinstance(pending,dict) or rule.confirm_token_path.lstrip("/") not in pending:
            return None  # the provider ran it straight away and queued nothing
        arguments = {rule.confirm_token_argument: resolve(pending,rule.confirm_token_path)}
        jsonschema.validate(arguments,tool.inputSchema)
        return await session.call_tool(tool.name,arguments)

    async def read_state(self,session,backend,rule,merged):
        r = backend.tools[rule.readback_tool]
        tool = await self.lookup(session,rule.readback_tool,r)
        args = {**rule.readback_arguments,**{key:resolve(merged,path) for key,path in rule.readback_arguments_from.items()}}
        return r, await session.call_tool(tool.name,self.validate(tool,r,args))

    async def current(self,session,backend,rule,merged):
        """Changes relative to live state, or None when this rule has nothing to read back."""
        if not rule.readback_expect:
            return None
        try:
            _, actual = await self.read_state(session,backend,rule,merged)
            observed = None if actual.isError else select(result_data(actual),rule.readback_select,merged,rule.readback_items)
        except Exception:
            observed = None
        return describe_changes(rule,merged,observed)

    async def readback(self,session,backend,rule,merged):
        try:
            r, actual = await self.read_state(session,backend,rule,merged)
            if actual.isError:
                return None
            if rule.readback_select:
                item = select(result_data(actual),rule.readback_select,merged,rule.readback_items)
                actual = types.CallToolResult(content=[types.TextContent(type="text",text=json.dumps(item))],
                                              structuredContent=item)
            compared = False
            for out_path,in_path in rule.readback_expect.items():
                try:
                    wanted = resolve(merged,in_path)
                except ValueError:
                    continue  # this write did not set that optional field
                if canonical(resolve(result_data(actual),out_path)) != canonical(wanted):
                    return None
                compared = True
            observed = sanitize(actual,r)
            return None if observed.isError else (observed, compared)
        except Exception:
            return None

    async def shutdown(self):
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks,return_exceptions=True)
        self.approvals.close()
        self.ledger.close()
