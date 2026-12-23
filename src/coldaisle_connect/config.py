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
    fixed_arguments: dict[str, object] = Field(default_factory=dict)
    allowed_arguments: dict[str, list[object]] = Field(default_factory=dict)
    allow_plain_text: bool = False

    @model_validator(mode="after")
    def check_constraints(self):
        if any(not values for values in self.allowed_arguments.values()):
            raise ValueError("argument allowlists may not be empty")
        if self.fixed_arguments.keys() & self.allowed_arguments.keys():
            raise ValueError("fixed and allowed arguments must be disjoint")
        return self


class Backend(Strict):
    namespace: str = Field(pattern=r"^[a-z][a-z0-9_]{0,30}$")
    url: str
    bearer_token_env: str | None = Field(default=None, pattern=r"^[A-Z_][A-Z0-9_]*$")
    tools: dict[str, Rule]

    @field_validator("url")
    @classmethod
    def validate_url(cls, value):
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("use a fixed HTTP(S) MCP endpoint without credentials, query or fragment")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError("non-loopback backends require HTTPS")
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
        return self


class Config(Strict):
    auth: Auth
    backends: list[Backend]
    writes_enabled: bool = False
    destructive_enabled: bool = False
    timeout_seconds: int = Field(default=30, ge=1, le=90)

    @model_validator(mode="after")
    def check_names(self):
        if len({b.namespace for b in self.backends}) != len(self.backends):
            raise ValueError("duplicate backend namespace")
        if self.destructive_enabled and not self.writes_enabled:
            raise ValueError("destructive operations require writes_enabled")
        names = [f"{b.namespace}__{n}" for b in self.backends for n in b.tools]
        if len(set(names)) != len(names) or any(len(n) > 128 for n in names):
            raise ValueError("ambiguous or overlong public tool name")
        return self


def load(path: str) -> Config:
    return Config.model_validate_json(Path(path).read_text())
