"""Pinned wire schemas and the bounded JSON Schema subset the kit validates with.

The kit verifies worker frames, part-set descriptions and published manifests
against bundled schemas so a clean clone needs no third-party packages.
Each copy is pinned by SHA-256
(see ``schemas/PROVENANCE.md``). The validator implements exactly the Draft
2020-12 keywords these schemas use; a unit test fails if a pinned schema gains
an unimplemented keyword.
"""

import hashlib
import json
import math
import re
from pathlib import Path

SCHEMA_DIR = Path(__file__).resolve().parent / "schemas"
WORKER = "worker-execution/worker.schema.json"
DESCRIPTION = "adapter-platform/part-set-description.schema.json"
MANIFEST = "adapter-platform/part-set-manifest.schema.json"
WIRE = "durable-submission/wire.schema.json"
ATTEMPT_OBSERVATION = "adapter-platform/attempt-observation.schema.json"
PINNED = {
    WORKER: "680a5f1e422351559e89b8c195475d7b0ec59ecb036d324e365d734ed33b9517",
    DESCRIPTION: "309844740550d5876cf90b3f7b2906ce1ddc3257d1f5dd4d760fb7f873284309",
    MANIFEST: "5cdcbef2bfd57b14408e0f386bdff220ee9da1e6df4ed73b653d7568b7cc15ed",
    WIRE: "78c884acc765ef933c5769ab2a1ef22e899b89ec201f609b4cb1bcb8b5f2a63c",
    ATTEMPT_OBSERVATION: "16e9b11ac740aa8b5946a57fcc25018732467dbb9cc347e9804b554bf6652f57",
}
ANNOTATIONS = {"$schema", "$id", "$comment", "title", "description", "default"}
SUPPORTED_KEYWORDS = ANNOTATIONS | {
    "$ref", "$defs", "type", "const", "enum", "allOf", "anyOf", "oneOf", "not",
    "properties", "required", "additionalProperties", "propertyNames",
    "minProperties", "maxProperties", "items", "minItems", "maxItems",
    "uniqueItems", "contains", "minLength", "maxLength", "pattern",
    "minimum", "maximum",
}
MAX_ERRORS = 32
_cache = {}


def load(name):
    """Load one pinned schema, refusing bytes that differ from the pin."""
    if name not in _cache:
        if name not in PINNED:
            raise ValueError("schema is not pinned")
        data = (SCHEMA_DIR / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != PINNED[name]:
            raise ValueError(f"pinned schema digest mismatch: {name}")
        _cache[name] = json.loads(data)
    return _cache[name]


def validate_named(value, name):
    return validate(value, load(name), SCHEMA_DIR / name)


def validate(value, schema, base=None):
    """Return up to ``MAX_ERRORS`` messages; an empty list means valid."""
    errors = []
    _check(value, schema, base or SCHEMA_DIR / "inline.json", schema, "$", errors)
    return errors[:MAX_ERRORS]


def _resolve(ref, base, root):
    file_part, _, pointer = ref.partition("#")
    if file_part:
        target = (base.parent / file_part).resolve()
        try:
            name = target.relative_to(SCHEMA_DIR.resolve()).as_posix()
        except ValueError:
            raise ValueError("schema reference leaves the pinned schema set") from None
        base, root = SCHEMA_DIR / name, load(name)
    node = root
    for part in [p for p in pointer.split("/") if p]:
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node, base, root


def _type_ok(value, kind):
    if kind == "object":
        return isinstance(value, dict)
    if kind == "array":
        return isinstance(value, list)
    if kind == "string":
        return isinstance(value, str)
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "null":
        return value is None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, float) and not math.isfinite(value):
        return False
    if kind == "integer":
        # Strict like the engine's decoders: 2.0 is not an integer on the wire.
        return isinstance(value, int)
    return kind == "number"


def _same(left, right):
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True) and (
        isinstance(left, bool) == isinstance(right, bool))


def _valid(value, schema, base, root):
    probe = []
    _check(value, schema, base, root, "$", probe)
    return not probe


def _check(value, schema, base, root, path, errors):
    if len(errors) >= MAX_ERRORS or schema is True:
        return
    if schema is False:
        errors.append(f"{path}: no value is allowed")
        return
    unknown = set(schema) - SUPPORTED_KEYWORDS
    if unknown:
        raise ValueError(f"unsupported schema keywords: {sorted(unknown)}")
    if "$ref" in schema:
        target, ref_base, ref_root = _resolve(schema["$ref"], base, root)
        _check(value, target, ref_base, ref_root, path, errors)
    kinds = schema.get("type")
    if kinds is not None:
        kinds = kinds if isinstance(kinds, list) else [kinds]
        if not any(_type_ok(value, kind) for kind in kinds):
            errors.append(f"{path}: expected {'|'.join(kinds)}")
            return
    if "const" in schema and not _same(value, schema["const"]):
        errors.append(f"{path}: expected constant {schema['const']!r}")
    if "enum" in schema and not any(_same(value, item) for item in schema["enum"]):
        errors.append(f"{path}: value is not in the enumeration")
    if "not" in schema and _valid(value, schema["not"], base, root):
        errors.append(f"{path}: matched a prohibited schema")
    for sub in schema.get("allOf", []):
        _check(value, sub, base, root, path, errors)
    if "anyOf" in schema and not any(_valid(value, s, base, root) for s in schema["anyOf"]):
        errors.append(f"{path}: matched no anyOf branch")
    if "oneOf" in schema:
        matches = sum(_valid(value, s, base, root) for s in schema["oneOf"])
        if matches != 1:
            errors.append(f"{path}: matched {matches} oneOf branches")
    if isinstance(value, dict):
        _check_object(value, schema, base, root, path, errors)
    elif isinstance(value, list):
        _check_array(value, schema, base, root, path, errors)
    elif isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{path}: shorter than minLength")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: longer than maxLength")
        if "pattern" in schema:
            pattern = schema["pattern"]
            # The pinned schemas use ECMAScript end anchors. Python's `$` also
            # matches immediately before a trailing newline during a search.
            match = re.fullmatch if pattern.startswith("^") and pattern.endswith("$") else re.search
            if match(pattern, value) is None:
                errors.append(f"{path}: does not match pattern")
    elif _type_ok(value, "number"):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: above maximum")


def _check_object(value, schema, base, root, path, errors):
    for key in schema.get("required", []):
        if key not in value:
            errors.append(f"{path}: missing required {key!r}")
    if len(value) < schema.get("minProperties", 0):
        errors.append(f"{path}: fewer than minProperties")
    if "maxProperties" in schema and len(value) > schema["maxProperties"]:
        errors.append(f"{path}: more than maxProperties")
    properties = schema.get("properties", {})
    extra = schema.get("additionalProperties", True)
    for key, item in value.items():
        if "propertyNames" in schema:
            _check(key, schema["propertyNames"], base, root, f"{path}.<{key}>", errors)
        if key in properties:
            _check(item, properties[key], base, root, f"{path}.{key}", errors)
        elif extra is False:
            errors.append(f"{path}: unexpected property {key!r}")
        elif isinstance(extra, dict):
            _check(item, extra, base, root, f"{path}.{key}", errors)


def _check_array(value, schema, base, root, path, errors):
    if len(value) < schema.get("minItems", 0):
        errors.append(f"{path}: fewer than minItems")
    if "maxItems" in schema and len(value) > schema["maxItems"]:
        errors.append(f"{path}: more than maxItems")
    if schema.get("uniqueItems"):
        encoded = [json.dumps(item, sort_keys=True) for item in value]
        if len(set(encoded)) != len(encoded):
            errors.append(f"{path}: items are not unique")
    if "contains" in schema and not any(_valid(i, schema["contains"], base, root) for i in value):
        errors.append(f"{path}: no item matches contains")
    if "items" in schema:
        for index, item in enumerate(value):
            _check(item, schema["items"], base, root, f"{path}[{index}]", errors)
