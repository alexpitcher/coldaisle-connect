"""Strict, operator-owned configuration; no credentials in configuration files."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Rule(Strict):
    risk: Literal["read", "write", "destructive"]
    description: str = Field(min_length=1, max_length=500)
    upstream_tool: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    fixed_arguments: dict[str, object] = Field(default_factory=dict)
    allowed_arguments: dict[str, list[object]] = Field(default_factory=dict)
    allow_plain_text: bool = False
    # Replace the provider's argument help where the fixed and allowed arguments change what applies.
    argument_descriptions: dict[str, str] = Field(default_factory=dict)
    # A client summary that omits the wired or wireless attachment gets it from the full record.
    client_attachment: bool = False
    correlate: bool = False  # include this read in connect__find
    schema_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    confirmation: Literal["plan", "direct"] = "plan"
    nested_allowlist: dict[str, list[object]] = Field(default_factory=dict)
    argument_schema: dict[str, object] | None = None
    success_expect: dict[str, object] = Field(default_factory=dict)
    preview_arguments: dict[str, object] = Field(default_factory=dict)
    preview_expect: dict[str, object] = Field(default_factory=dict)
    preview_token_path: str | None = None
    preview_token_argument: str | None = None
    output_paths: list[str] = Field(default_factory=list)
    output_max_bytes: int = Field(default=128_000, ge=128, le=1_000_000)
    # Some providers queue a destructive change and run it only when a second tool gets their token.
    confirm_tool: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    confirm_schema_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    confirm_token_path: str | None = None
    confirm_token_argument: str | None = None
    # For exact undo: was there an explicit setting before the write? If not, restoring values is not
    # enough and restore_tool removes what the write created.
    # Check a name against the provider's own list first, so a typo is not mistaken for "no data".
    choices_tool: str | None = None
    choices_arguments: dict[str, object] = Field(default_factory=dict)
    choices_argument: str | None = None
    # Check a radio change against what this AP model reports: which radios it has and their power range.
    radio_tool: str | None = None
    prior_tool: str | None = None
    prior_arguments_from: dict[str, str] = Field(default_factory=dict)
    prior_items: str | None = None
    prior_select: dict[str, str] = Field(default_factory=dict)
    restore_tool: str | None = None
    restore_arguments: dict[str, object] = Field(default_factory=dict)
    readback_tool: str | None = None
    readback_arguments: dict[str, object] = Field(default_factory=dict)
    readback_arguments_from: dict[str, str] = Field(default_factory=dict)
    readback_expect: dict[str, str] = Field(default_factory=dict)
    readback_select: dict[str, str] = Field(default_factory=dict)  # list replies: item field -> argument pointer
    readback_items: str | None = None  # where the list sits inside the reply

    @model_validator(mode="after")
    def check_constraints(self):
        if self.correlate and self.risk != "read":
            raise ValueError("only read tools can be correlated")
        if self.risk != "read" and not self.schema_sha256:
            raise ValueError("mutating tools require a reviewed schema fingerprint")
        if self.risk == "destructive" and self.confirmation != "plan":
            raise ValueError("destructive operations require a plan")
        from .policy import pointer_parts, local_schema
        if self.argument_schema is not None:
            local_schema(self.argument_schema)
        if bool(self.preview_token_path) != bool(self.preview_token_argument):
            raise ValueError("preview token requires both pointer and argument name")
        if self.preview_token_path:
            pointer_parts(self.preview_token_path)
        if (self.preview_expect or self.preview_token_path) and not self.preview_arguments:
            raise ValueError("preview checks require explicit preview overrides")
        if self.preview_arguments and (self.risk == "read" or not self.preview_arguments.keys() <= self.fixed_arguments.keys()):
            raise ValueError("preview overrides must be operator-fixed mutation arguments")
        if self.preview_token_argument and self.preview_token_argument not in self.fixed_arguments:
            raise ValueError("preview token argument must be operator controlled")
        for path in [*self.nested_allowlist, *self.output_paths, *self.readback_arguments_from.values(), *self.readback_expect, *self.readback_expect.values(), *self.readback_select.values(), *self.success_expect, *self.preview_expect]:
            pointer_parts(path)
        if self.confirm_tool:
            if self.risk == "read" or not (self.confirm_schema_sha256 and self.confirm_token_path and self.confirm_token_argument):
                raise ValueError("a confirm step needs a reviewed fingerprint, token pointer and argument")
            pointer_parts(self.confirm_token_path)
        if self.prior_tool:
            if not (self.prior_items and self.prior_select and self.restore_tool):
                raise ValueError("a prior-state check needs a list pointer, a selector and a restore tool")
            for path in [self.prior_items, *self.prior_select.values(), *self.prior_arguments_from.values()]:
                pointer_parts(path)
        if self.readback_items:
            pointer_parts(self.readback_items)
            if not self.readback_select:
                raise ValueError("readback_items requires readback_select")
        if self.readback_arguments.keys() & self.readback_arguments_from.keys():
            raise ValueError("readback argument sources overlap")
        if not self.readback_tool and (self.readback_arguments or self.readback_arguments_from or self.readback_expect or self.readback_select):
            raise ValueError("readback mappings require a readback tool")
        if any(not values for values in [*self.allowed_arguments.values(), *self.nested_allowlist.values()]):
            raise ValueError("argument allowlists may not be empty")
        if self.fixed_arguments.keys() & self.allowed_arguments.keys():
            raise ValueError("fixed and allowed arguments must be disjoint")
        return self


class Backend(Strict):
    namespace: str = Field(pattern=r"^[a-z][a-z0-9_]{0,30}$")
    # What an operator calls this instance, to tell apart controllers that use the same local site name.
    label: str | None = Field(default=None, max_length=80)
    url: str
    bearer_token_env: str | None = Field(default=None, pattern=r"^[A-Z_][A-Z0-9_]*$")
    headers: dict[str, str] = Field(default_factory=dict)
    tools: dict[str, Rule]

    @field_validator("url")
    @classmethod
    def validate_url(cls, value):
        import re
        parsed = urlsplit(value)
        # Some local providers select a tool set with a query flag. Never let a credential travel in one.
        flags = parsed.query and (parsed.hostname not in {"127.0.0.1", "::1", "localhost"}
                                  or re.search(r"token|key|secret|pass|auth|sig|cred", parsed.query, re.I))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or flags or parsed.fragment:
            raise ValueError("use a fixed HTTP(S) MCP endpoint without credentials, query or fragment")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("non-loopback backends require HTTPS")
        return value

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, value):
        import re
        for name, content in value.items():
            if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", name) or re.search(r"authorization|cookie|token|secret|key|^host$", name, re.I):
                raise ValueError("static headers must be non-secret; use bearer_token_env for credentials")
            if len(content) > 256 or "\r" in content or "\n" in content:
                raise ValueError("invalid header value")
        return value

    @field_validator("tools")
    @classmethod
    def validate_tools(cls, value):
        import re
        if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", name) for name in value):
            raise ValueError("invalid upstream tool name")
        return value

    def token(self):
        if self.bearer_token_env is None:
            return None
        value = os.environ.get(self.bearer_token_env)
        if not value:
            raise RuntimeError("configured backend credential is missing")
        return value


class Auth(Strict):
    issuer: str
    jwks_url: str
    audience: str
    resource_url: str
    subjects: list[str] = Field(min_length=1)
    read_scope: str = "connect.read"
    write_scope: str = "connect.write"
    destructive_scope: str = "connect.destructive"
    # Optional per-subject narrowing: a listed subject sees only tools matching these name patterns.
    grants: dict[str, list[str]] = Field(default_factory=dict)

    @field_validator("issuer", "jwks_url", "resource_url")
    @classmethod
    def https_only(cls, value):
        p = urlsplit(value)
        if p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment:
            raise ValueError("auth endpoints must be HTTPS URLs without credentials")
        return value

    @model_validator(mode="after")
    def check_scopes(self):
        scopes = {self.read_scope, self.write_scope, self.destructive_scope}
        if len(scopes) != 3 or any(not s or " " in s for s in scopes):
            raise ValueError("three distinct scopes are required")
        if not self.grants.keys() <= set(self.subjects):
            raise ValueError("grants may only name configured subjects")
        return self


class Config(Strict):
    auth: Auth
    backends: list[Backend]
    writes_enabled: bool = False
    destructive_enabled: bool = False
    timeout_seconds: int = Field(default=30, ge=1, le=90)
    ledger_path: str = "operations.local.db"
    # Writes matching these names (shell patterns) wait for an operator to release them.
    approval_required: list[str] = Field(default_factory=list)
    approval_ttl_seconds: int = Field(default=3600, ge=60, le=86_400)
    max_running_writes: int = Field(default=16, ge=1, le=100)
    write_wait_seconds: float = Field(default=20, ge=0, le=60)  # then answer "running" and finish in the background
    plan_ttl_seconds: int = Field(default=300, ge=10, le=3600)
    max_background_operations: int = Field(default=4, ge=1, le=20)

    @model_validator(mode="after")
    def check_names(self):
        if len({b.namespace for b in self.backends}) != len(self.backends):
            raise ValueError("duplicate backend namespace")
        if self.destructive_enabled and not self.writes_enabled:
            raise ValueError("destructive operations require writes_enabled")
        names = [f"{b.namespace}__{n}" for b in self.backends for n in b.tools]
        if len(set(names)) != len(names) or any(len(n) > 128 for n in names):
            raise ValueError("ambiguous or overlong public tool name")
        if "connect" in {b.namespace for b in self.backends}:
            raise ValueError("connect is a reserved namespace")
        for b in self.backends:
            for rule in b.tools.values():
                if rule.choices_tool is not None and (not rule.choices_argument or b.tools.get(rule.choices_tool) is None
                                                      or b.tools[rule.choices_tool].risk != "read"):
                    raise ValueError("choices_tool needs a read tool on the same backend and an argument pointer")
                if rule.radio_tool is not None and getattr(b.tools.get(rule.radio_tool), "risk", None) != "read":
                    raise ValueError("radio_tool needs a read tool on the same backend")
                if rule.prior_tool is not None:
                    if b.tools.get(rule.prior_tool) is None or b.tools[rule.prior_tool].risk != "read":
                        raise ValueError("prior_tool must reference a configured read tool on the same backend")
                    if rule.restore_tool not in b.tools:
                        raise ValueError("restore_tool must be configured on the same backend")
                if rule.readback_tool is not None:
                    target = b.tools.get(rule.readback_tool)
                    if not target or target.risk != "read":
                        raise ValueError("readback_tool must reference a configured read tool on the same backend")
        return self


def load(path: str) -> Config:
    return Config.model_validate_json(Path(path).read_text())
