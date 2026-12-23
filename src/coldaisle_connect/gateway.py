"""Explicit per-tool policy over upstream MCP servers. No vendor API duplication."""
from __future__ import annotations

import asyncio
import json
import hashlib
import logging
import re
from contextlib import asynccontextmanager
from copy import deepcopy

import httpx
import jsonschema
from mcp import ClientSession, types
from mcp.client.streamable_http import streamable_http_client
from .config import Config, Backend, Rule

LOG = logging.getLogger("coldaisle.audit")
SENSITIVE = re.compile(r"password|passphrase|secret|token|api.?key|private.?key|credential|psk|community|authorization|cookie|pin.?code", re.I)


def redact(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if SENSITIVE.search(k) else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def sanitize(result: types.CallToolResult, rule: Rule) -> types.CallToolResult:
    if result.isError:
        return failure("Upstream reported failure; inspect private backend logs.")
    if result.structuredContent is not None:
        data = redact(result.structuredContent)
        blocks = [types.TextContent(type="text", text=json.dumps(data))]
        return types.CallToolResult(content=blocks, structuredContent=data)
    blocks = []
    for block in result.content:
        if not isinstance(block, types.TextContent):
            continue
        try:
            data = redact(json.loads(block.text))
            blocks.append(types.TextContent(type="text", text=json.dumps(data)))
        except (ValueError, TypeError):
            if rule.allow_plain_text:
                blocks.append(types.TextContent(type="text", text=block.text))
    if not blocks:
        return failure("Upstream returned no permitted content; review output policy.")
    return types.CallToolResult(content=blocks)


def failure(message: str):
    return types.CallToolResult(isError=True, content=[types.TextContent(type="text", text=message)])


@asynccontextmanager
async def upstream(backend: Backend, timeout: int):
    token = backend.token()
    headers = {"Authorization": f"Bearer {token}"} if token else {}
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
    def __init__(self, configuration: Config, connector=upstream):
        self.config = configuration
        self.connector = connector
        self.routes = {f"{b.namespace}__{name}": (b, name, rule)
                       for b in configuration.backends for name, rule in b.tools.items()}

    def permitted(self, rule, scopes):
        a = self.config.auth
        if a.read_scope not in scopes:
            return False
        if rule.risk == "read":
            return True
        if not self.config.writes_enabled or a.write_scope not in scopes:
            return False
        return rule.risk == "write" or (self.config.destructive_enabled and a.destructive_scope in scopes)

    @staticmethod
    def schema(tool, rule):
        schema = deepcopy(tool.inputSchema)
        if schema.get("type") != "object":
            raise ValueError("Only object input schemas supported")
        # The gateway injects fixed arguments; they are not client inputs.
        for key in rule.fixed_arguments:
            if key not in schema.get("properties", {}):
                raise ValueError("Configured fixed argument not advertised")
            schema.get("properties", {}).pop(key, None)
            schema["required"] = [x for x in schema.get("required", []) if x != key]
        # Argument constraints are enforced again on every invocation.
        for key, values in rule.allowed_arguments.items():
            if key not in schema.get("properties", {}):
                raise ValueError("Configured constrained argument not advertised")
            schema["properties"][key] = {"allOf": [schema["properties"][key], {"enum": values}]}
            schema["required"] = sorted(set(schema.get("required", []) + [key]))
        schema["additionalProperties"] = False
        return schema

    @staticmethod
    def check_annotation(tool, rule):
        # Do not let a declared read tool contradict upstream's own annotations.
        if rule.risk == "read" and (not tool.annotations or tool.annotations.readOnlyHint is not True):
            return False
        return True

    async def list_tools(self, scopes):
        result = []
        for backend in self.config.backends:
            allowed = {name: rule for name, rule in backend.tools.items() if self.permitted(rule, scopes)}
            if not allowed:
                continue
            try:
                async with asyncio.timeout(self.config.timeout_seconds):
                    async with self.connector(backend, self.config.timeout_seconds) as session:
                        found = await all_tools(session)
                for tool in found:
                    rule = allowed.get(tool.name)
                    if rule is None or not self.check_annotation(tool, rule):
                        continue
                    try:
                        schema = self.schema(tool, rule)
                    except ValueError:
                        continue
                    result.append(types.Tool(name=f"{backend.namespace}__{tool.name}",
                        description=rule.description, inputSchema=schema,
                        annotations=types.ToolAnnotations(readOnlyHint=rule.risk == "read",
                            destructiveHint=rule.risk != "read", idempotentHint=False, openWorldHint=True)))
            except Exception:
                LOG.warning("discovery_failed backend=%s", backend.namespace)
        return result

    async def call(self, name, args, scopes, subject):
        route = self.routes.get(name)
        if not route or not self.permitted(route[2], scopes):
            LOG.warning("denied tool=%s", name if route else "unlisted")
            return failure("Tool not permitted.")
        backend, original, rule = route
        if set(args) & rule.fixed_arguments.keys():
            return failure("Fixed arguments cannot be overridden.")
        # Never log arguments, credential material, results or remote error payloads.
        actor = hashlib.sha256((subject or "").encode()).hexdigest()[:16]
        LOG.info("started tool=%s risk=%s actor=%s", name, rule.risk, actor)
        try:
            async with asyncio.timeout(self.config.timeout_seconds):
                async with self.connector(backend, self.config.timeout_seconds) as session:
                    tool = next((t for t in await all_tools(session) if t.name == original), None)
                    if tool is None or not self.check_annotation(tool, rule):
                        return failure("Upstream tool unavailable or policy mismatch.")
                    jsonschema.validate(args, self.schema(tool, rule))
                    merged = {**args, **rule.fixed_arguments}
                    jsonschema.validate(merged, tool.inputSchema)
                    result = sanitize(await session.call_tool(original, merged), rule)
            LOG.info("completed tool=%s success=%s", name, not result.isError)
            return result
        except jsonschema.ValidationError:
            return failure("Arguments do not satisfy the approved tool schema.")
        except Exception:
            LOG.warning("failed tool=%s", name)
            return failure("Upstream call failed or timed out; a write may have executed. Check live state before retrying.")
