"""Canonical JSON and strict parsing for measured inputs."""

import json


def canonical(value):
    # Measured metadata: integral safe numbers and valid Unicode only.
    # Sort UTF-16 units, not Python's Unicode scalar order (RFC 8785).
    if value is None or type(value) is bool:
        return json.dumps(value)
    if type(value) is int:
        if abs(value) > 2**53 - 1:
            raise ValueError("unsafe JSON integer")
        return str(value)
    if isinstance(value, str):
        value.encode("utf-8", errors="strict")
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    if isinstance(value, dict) and all(isinstance(k, str) for k in value):
        keys = sorted(value, key=lambda k: k.encode("utf-16be"))
        return "{" + ",".join(canonical(k) + ":" + canonical(value[k]) for k in keys) + "}"
    raise ValueError("unsupported canonical JSON value")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def read_json(data):
    return json.loads(data, object_pairs_hook=unique_object,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite JSON")))
