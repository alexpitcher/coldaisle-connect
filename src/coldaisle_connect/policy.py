"""Deterministic schema fingerprints, JSON Pointer constraints and output selection."""
import hashlib
import json
import re


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def fingerprint(tool):
    return digest({"name": tool.name, "description": tool.description, "input": tool.inputSchema,
                   "output": tool.outputSchema,
                   "annotations": tool.annotations.model_dump(mode="json") if tool.annotations else None})


def pointer_parts(path):
    if not isinstance(path, str) or not path.startswith("/") or re.search(r"~(?![01])", path):
        raise ValueError("use non-root RFC 6901 JSON pointers")
    return [part.replace("~1", "/").replace("~0", "~") for part in path[1:].split("/")]


def resolve(data, path):
    for part in pointer_parts(path):
        if isinstance(data, dict) and part in data:
            data = data[part]
        elif isinstance(data, list) and re.fullmatch(r"0|[1-9][0-9]*", part) and len(part) < 9 and int(part) < len(data):
            data = data[int(part)]
        else:
            raise ValueError("configured JSON pointer absent")
    return data


def check_nested(data, constraints):
    for path, choices in constraints.items():
        if canonical(resolve(data, path)) not in {canonical(v) for v in choices}:
            raise ValueError("nested argument not permitted")


def project(data, paths):
    if not paths:
        return data
    # Return pointer-keyed fields, not reconstructed arbitrary structures.
    return {path: resolve(data, path) for path in paths}


def local_schema(schema):
    """Reject remote references; validation must not fetch external resources."""
    if isinstance(schema, dict):
        for key,value in schema.items():
            if key in {"$ref","$dynamicRef","$recursiveRef"} and (not isinstance(value,str) or not value.startswith("#")):
                raise ValueError("remote schema references prohibited")
            if key == "$id" and isinstance(value,str) and not value.startswith("#"):
                raise ValueError("external schema identity prohibited")
            local_schema(value)
    elif isinstance(schema,list):
        for value in schema:
            local_schema(value)


def matches(data, expected):
    return all(canonical(resolve(data,path)) == canonical(value) for path,value in expected.items())
