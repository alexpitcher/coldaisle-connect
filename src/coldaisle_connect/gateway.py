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
from .ledger import Ledger
from .policy import fingerprint, check_nested, project, resolve, canonical, local_schema, matches

LOG = logging.getLogger("coldaisle.audit")
SENSITIVE = re.compile(r"password|passphrase|secret|token|api.?key|private.?key|credential|psk|community|authorization|cookie|pin.?code|magic|claim.?code|auth.?key|x_ssh", re.I)


def redact(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if SENSITIVE.search(k) else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def sanitize(result: types.CallToolResult, rule: Rule) -> types.CallToolResult:
    if result.isError:
        if rule.risk == "read":
            return failure(upstream_error(result))
        return failure("Upstream reported failure; inspect private backend logs.")
    if result.structuredContent is not None:
        data = redact(project(result.structuredContent, rule.output_paths))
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
        data = result.structuredContent
        # FastMCP may wrap list/scalar under result. Keep the original contract.
        return data
    if len(result.content)==1 and isinstance(result.content[0],types.TextContent):
        try:
            return json.loads(result.content[0].text)
        except ValueError:
            pass
    return None


TOKENISH = re.compile(r"[A-Za-z0-9+/_=-]{32,}")


def explain(error):
    """Name the field that failed validation, without echoing supplied or upstream values."""
    # The upstream client's task groups wrap errors raised inside a session.
    while isinstance(error, BaseExceptionGroup) and len(error.exceptions) == 1:
        error = error.exceptions[0]
    if not isinstance(error, jsonschema.ValidationError):
        return ""
    where = "/".join(str(part) for part in error.absolute_path) or "arguments"
    if error.validator == "required":
        missing = [name for name in error.validator_value if isinstance(error.instance, dict) and name not in error.instance]
        return f" Missing required field(s) in {where}: {', '.join(missing)}."
    return f" Field {where} failed the '{error.validator}' rule."


def upstream_error(result):
    """A short, scrubbed provider message so a caller can correct a read request."""
    text = " ".join(block.text for block in result.content if isinstance(block, types.TextContent))
    if not text or SENSITIVE.search(text):
        return "Upstream reported failure; inspect private backend logs."
    return "Upstream reported failure: " + TOKENISH.sub("[REDACTED]", " ".join(text.split()))[:400]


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
        self.tasks = set()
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
        if rule.schema_sha256 and fingerprint(tool) != rule.schema_sha256:
            return False
        if rule.risk == "read" and (not tool.annotations or tool.annotations.readOnlyHint is not True):
            return False
        return True

    async def list_tools(self, scopes):
        result = self.control_tools(scopes)
        for backend in self.config.backends:
            allowed = {name: rule for name, rule in backend.tools.items() if self.permitted(rule, scopes)}
            if not allowed:
                continue
            try:
                async with asyncio.timeout(self.config.timeout_seconds):
                    async with self.connector(backend, self.config.timeout_seconds) as session:
                        found = await all_tools(session)
                catalog = {t.name: t for t in found}
                for name, rule in allowed.items():
                    tool = catalog.get(rule.upstream_tool or name)
                    if tool is None or not self.check_annotation(tool, rule) or (rule.risk != "read" and rule.confirmation == "plan"):
                        continue
                    try:
                        schema = self.schema(tool, rule)
                    except ValueError:
                        continue
                    result.append(types.Tool(name=f"{backend.namespace}__{name}",
                        description=rule.description, inputSchema=schema,
                        annotations=types.ToolAnnotations(readOnlyHint=rule.risk == "read",
                            destructiveHint=rule.risk != "read", idempotentHint=False, openWorldHint=True)))
            except Exception:
                LOG.warning("discovery_failed backend=%s", backend.namespace)
        return result

    def control_tools(self, scopes):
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
        ]
        if any(r.risk != "read" and r.confirmation == "plan" and self.permitted(r, scopes) for _,_,r in self.routes.values()):
            result += [
                spec("connect__write_catalog","List permitted plan-required write tools and their argument schemas",{},[],True),
                spec("connect__plan","Validate and preview a write; no device changes",{"tool":string,"arguments":args},["tool","arguments"],False),
                spec("connect__apply","Apply an actor-bound one-shot plan using exactly the reviewed arguments",
                     {"operation_id":string,"tool":string,"arguments":args,"background":{"type":"boolean"}},
                     ["operation_id","tool","arguments"],False),
            ]
        return result

    async def write_catalog(self, scopes):
        catalog = []
        for name, (backend, original, rule) in self.routes.items():
            if rule.risk == "read" or rule.confirmation != "plan" or not self.permitted(rule, scopes):
                continue
            try:
                async with asyncio.timeout(self.config.timeout_seconds):
                    async with self.connector(backend,self.config.timeout_seconds) as session:
                        tool = await self.lookup(session, original, rule)
                        catalog.append({"name":name,"description":rule.description,"inputSchema":self.schema(tool,rule)})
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

    def binding(self, name, rule, args):
        return self.ledger.binding({"name":name,"rule":rule.model_dump(mode="json"),"args":args})

    async def plan(self, name, args, scopes, subject):
        route = self.routes.get(name)
        if not route or route[2].risk == "read" or route[2].confirmation != "plan" or not self.permitted(route[2],scopes):
            return failure("Write plan not permitted.")
        backend, original, rule = route
        try:
            async with asyncio.timeout(self.config.timeout_seconds):
                async with self.connector(backend,self.config.timeout_seconds) as session:
                    merged = self.validate(await self.lookup(session,original,rule),rule,args)
            op = self.ledger.create(subject,name,self.binding(name,rule,args),self.config.plan_ttl_seconds)
            return {"operation_id":op,"tool":name,"expires_in_seconds":self.config.plan_ttl_seconds,
                    "arguments":redact(merged),"risk":rule.risk,"status":"planned"}
        except Exception as error:
            return failure("Plan rejected: schema, scope or target validation failed." + explain(error))

    async def apply(self, op, name, args, scopes, subject, background=False):
        route = self.routes.get(name)
        if not route or route[2].risk == "read" or route[2].confirmation != "plan" or not self.permitted(route[2],scopes):
            return failure("Write not permitted.")
        if background and len(self.tasks) >= self.config.max_background_operations:
            return failure("Background capacity exhausted; the plan was not consumed.")
        if not self.ledger.claim(op,subject,name,self.binding(name,route[2],args)):
            return failure("Plan expired, already used, differs from reviewed arguments, or belongs to another actor.")
        if background:
            task = asyncio.create_task(self.execute(name,args,scopes,subject,op),name="connect-operation")
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)
            return {"operation_id":op,"status":"running"}
        return await self.execute(name,args,scopes,subject,op)

    async def call(self, name, args, scopes, subject):
        if not subject or self.config.auth.read_scope not in scopes:
            return failure("Authentication required.")
        if name.startswith("connect__"):
            allowed = {t.name:t for t in self.control_tools(scopes)}
            try:
                jsonschema.validate(args,allowed[name].inputSchema)
                if name == "connect__operation_status":
                    return self.ledger.get(args["operation_id"],subject) or failure("Operation not found.")
                if name == "connect__operations":
                    return {"operations":self.ledger.list(subject)}
                if name == "connect__write_catalog":
                    return await self.write_catalog(scopes)
                if name == "connect__plan":
                    return await self.plan(args["tool"],args["arguments"],scopes,subject)
                if name == "connect__apply":
                    return await self.apply(args["operation_id"],args["tool"],args["arguments"],scopes,subject,args.get("background",False))
            except Exception:
                return failure("Control operation rejected.")
        route = self.routes.get(name)
        if not route or not self.permitted(route[2], scopes):
            LOG.warning("denied tool=%s", name if route else "unlisted")
            return failure("Tool not permitted.")
        rule = route[2]
        if rule.risk != "read" and rule.confirmation != "direct":
            return failure("Use connect__plan and connect__apply for this write.")
        op = None
        if rule.risk != "read":
            binding = self.binding(name,rule,args)
            if self.ledger.unresolved(subject,binding):
                return failure("An identical write is running or has an unknown outcome. Read live state before retrying.")
            op = self.ledger.create(subject,name,binding,self.config.plan_ttl_seconds,state="running")
        return await self.execute(name,args,scopes,subject,op)

    async def execute(self,name,args,scopes,subject,op=None):
        backend, original, rule = self.routes[name]
        sent = False
        state, note = "failed", "Validation rejected before dispatch"
        result = failure(note)
        LOG.info("started tool=%s risk=%s actor=%s operation=%s",name,rule.risk,self.ledger.actor(subject)[:16],op)
        try:
            if not self.permitted(rule,scopes):
                raise ValueError("permission revoked")
            async with asyncio.timeout(self.config.timeout_seconds):
                async with self.connector(backend,self.config.timeout_seconds) as session:
                    tool = await self.lookup(session,original,rule)
                    merged = self.validate(tool,rule,args)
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
                    sent = True
                    raw = await session.call_tool(tool.name,merged)
                    if not raw.isError and rule.success_expect and not matches(result_data(raw),rule.success_expect):
                        raw = failure("Upstream operation did not satisfy expected success condition.")
                    data = result_data(raw)
                    if isinstance(data,dict) and (data.get("success") is False or data.get("error") is True):
                        raw = failure("Upstream returned an unsuccessful result.")
                    result = sanitize(raw,rule)
                    state = "succeeded" if not result.isError else "unknown" if op else "failed"
                    note = "Upstream returned success" if state == "succeeded" else "Upstream outcome not established"
                    if op and state == "succeeded" and rule.readback_tool:
                        observed = await self.readback(session,backend,rule,merged)
                        if observed is None:
                            state,note = "unknown","Write returned success; readback not established"
                        else:
                            observed, compared = observed
                            state,note = "succeeded","Write returned success; readback matched" if compared else "Write returned success; readback retrieved"
                            result = types.CallToolResult(content=result.content + observed.content,
                                structuredContent={"write":result.structuredContent,"readback":observed.structuredContent})
        except asyncio.CancelledError:
            state,note = ("unknown","Interrupted after dispatch; inspect state") if sent else ("failed","Cancelled before dispatch")
            raise
        except Exception as error:
            state,note = ("unknown","Dispatch outcome unknown; inspect state before retry") if sent else ("failed","Validation or connection failed before dispatch." + explain(error))
            result = failure(note)
        finally:
            if op:
                self.ledger.finish(op,state,note)
            LOG.info("completed tool=%s state=%s operation=%s",name,state,op)
        if op:
            status = {"operation_id":op,"status":state,"note":note}
            return types.CallToolResult(isError=state!="succeeded",
                 content=[types.TextContent(type="text",text=json.dumps(status))]+result.content,
                 structuredContent={"operation":status,"result":result.structuredContent})
        return result

    async def readback(self,session,backend,rule,merged):
        r = backend.tools[rule.readback_tool]
        try:
            tool = await self.lookup(session,rule.readback_tool,r)
            args = {**rule.readback_arguments,**{key:resolve(merged,path) for key,path in rule.readback_arguments_from.items()}}
            actual = await session.call_tool(tool.name,self.validate(tool,r,args))
            if actual.isError:
                return None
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
        self.ledger.close()
