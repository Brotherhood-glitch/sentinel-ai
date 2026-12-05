"""Validation of tool-call arguments: structure, limits and per-tool schemas.

All findings produced here are **mandatory**: malformed or out-of-schema
arguments always block the tool call.
"""

from __future__ import annotations

import json
import math
from typing import Any, Iterator

from sentinel.core.config import ArgumentSpec, ToolSchema
from sentinel.core.operations import Finding


def _finding(rule: str, message: str, location: str, severity: str = "high") -> Finding:
    return Finding(rule_id=f"arguments.{rule}", category="arguments", severity=severity,
                   message=message, location=location, mandatory=True)


def validate_structure(arguments: Any, *, max_bytes: int, max_depth: int) -> list[Finding]:
    """Check that arguments are a JSON-safe mapping within size/depth limits.

    Allowed values: str, int, float (finite), bool, None, list, and dicts with
    string keys. Anything else (objects, bytes, functions...) is rejected,
    because Sentinel cannot reliably inspect it.
    """
    if not isinstance(arguments, dict):
        return [_finding("not_a_mapping",
                         f"arguments must be a mapping, got {type(arguments).__name__}",
                         "arguments")]

    problems: list[Finding] = []

    def walk(value: Any, path: str, depth: int) -> None:
        if problems:
            return  # first structural problem is enough; avoid floods
        if depth > max_depth:
            problems.append(_finding("too_deep", f"nesting deeper than {max_depth}", path))
            return
        if isinstance(value, dict):
            for k, v in value.items():
                if not isinstance(k, str):
                    problems.append(_finding("bad_key", f"non-string key {k!r}", path))
                    return
                walk(v, f"{path}.{k}", depth + 1)
        elif isinstance(value, list):
            for i, v in enumerate(value):
                walk(v, f"{path}[{i}]", depth + 1)
        elif isinstance(value, float):
            if not math.isfinite(value):
                problems.append(_finding("non_finite", "NaN/Infinity not allowed", path))
        elif value is None or isinstance(value, (str, bool, int)):
            pass
        else:
            problems.append(_finding("unsupported_type",
                                     f"unsupported value type {type(value).__name__}", path))

    walk(arguments, "arguments", 0)
    if problems:
        return problems

    size = len(json.dumps(arguments, separators=(",", ":"), ensure_ascii=False)
               .encode("utf-8"))
    if size > max_bytes:
        return [_finding("too_large", f"arguments are {size} bytes (limit {max_bytes})",
                         "arguments")]
    return []


def _type_ok(value: Any, arg_type: str) -> bool:
    if arg_type == "string":
        return isinstance(value, str)
    if arg_type == "boolean":
        return isinstance(value, bool)
    if arg_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if arg_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return False


def _check_arg(name: str, value: Any, spec: ArgumentSpec) -> list[Finding]:
    loc = f"arguments.{name}"
    if not _type_ok(value, spec.type):
        return [_finding("wrong_type", f"'{name}' must be {spec.type}", loc)]
    out: list[Finding] = []
    if spec.max_length is not None and len(value) > spec.max_length:
        out.append(_finding("too_long", f"'{name}' longer than {spec.max_length}", loc))
    if spec.min is not None and value < spec.min:
        out.append(_finding("below_min", f"'{name}' below minimum {spec.min}", loc))
    if spec.max is not None and value > spec.max:
        out.append(_finding("above_max", f"'{name}' above maximum {spec.max}", loc))
    if spec.enum is not None and value not in spec.enum:
        out.append(_finding("not_in_enum", f"'{name}' is not one of the allowed values",
                            loc))
    return out


def validate_schema(arguments: dict[str, Any], schema: ToolSchema) -> list[Finding]:
    """Check arguments against a tool's configured schema."""
    findings: list[Finding] = []
    for name, spec in schema.arguments.items():
        if name not in arguments:
            if spec.required:
                findings.append(_finding("missing", f"required argument '{name}' missing",
                                         f"arguments.{name}"))
            continue
        findings.extend(_check_arg(name, arguments[name], spec))
    if not schema.allow_extra_arguments:
        for extra in sorted(set(arguments) - set(schema.arguments)):
            findings.append(_finding("unexpected", f"unexpected argument '{extra}'",
                                     f"arguments.{extra}"))
    return findings


def iter_strings(value: Any, path: str = "arguments") -> Iterator[tuple[str, str]]:
    """Yield ``(location, string)`` for every string (keys included) in a structure."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield f"{path}.<key>", k
            yield from iter_strings(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            yield from iter_strings(v, f"{path}[{i}]")
