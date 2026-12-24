"""Deterministic inputs and request vectors derived from a task declaration.

Only standard-library encoders are used: PNG (RGB or RGBA), a minimal
OpenEXR 2.0 header carrying the data window, and an OBJ tetrahedron. The
admission vectors follow the declared parameter schema and constraints, so a
fourth adapter for an existing shape needs no kit change.
"""

import struct
import zlib
from itertools import combinations

UNDECLARED = "__conformance_undeclared__"
IMAGE_SIZE = 64
MISALIGNED_SIZE = 32
CONSTRAINT_VECTORS_MAX = 128
PNG_TRUECOLOR = "png_truecolor"
TETRAHEDRON_OBJ = (
    b"v 0.0 0.0 0.0\nv 1.0 0.0 0.0\nv 0.0 1.0 0.0\nv 0.0 0.0 1.0\n"
    b"f 1 2 3\nf 1 2 4\nf 2 3 4\nf 1 3 4\n"
)
MEDIA_FOR_REPRESENTATION = {
    "rgb": "image/png",
    "rgba": "image/png",
    PNG_TRUECOLOR: "image/png",
    "labels": "image/x-exr",
    "obj": "model/obj",
}


def png(width, height, alpha=None):
    """``alpha``: None (RGB), ``foreground``, ``transparent`` or ``opaque``."""
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            rows.extend((120, 180, 220))
            if alpha == "foreground":
                inside = width // 4 <= x < 3 * width // 4 and height // 4 <= y < 3 * height // 4
                rows.append(255 if inside else 0)
            elif alpha == "transparent":
                rows.append(0)
            elif alpha == "opaque":
                rows.append(255)
    header = struct.pack(">IIBBBBB", width, height, 8, 2 if alpha is None else 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(bytes(rows))) + chunk(b"IEND", b""))


def exr(width, height):
    window = struct.pack("<iiii", 0, 0, width - 1, height - 1)
    attribute = struct.pack("<I", len(window)) + window
    return (struct.pack("<II", 20000630, 2)
            + b"dataWindow\x00box2i\x00" + attribute
            + b"displayWindow\x00box2i\x00" + attribute + b"\x00")


def role_bytes(representation, size=IMAGE_SIZE):
    if representation in ("rgba", PNG_TRUECOLOR):
        return png(size, size, alpha="foreground")
    if representation == "rgb":
        return png(size, size)
    if representation == "labels":
        return exr(size, size)
    if representation == "obj":
        return TETRAHEDRON_OBJ
    raise ValueError(f"representation {representation!r} has no conformance input")


def input_plan(input_schema):
    """``[(role, media_type, representation)]`` for every declared role.

    Prefer representations we can generate with valid foreground alpha.
    """
    plan = []
    for role, entry in input_schema["properties"].items():
        representations = entry["x-representations"]
        chosen = next((name for name in ("rgba", PNG_TRUECOLOR) if name in representations),
                      representations[0])
        media = MEDIA_FOR_REPRESENTATION.get(chosen)
        if media not in entry["x-media-types"]:
            media = entry["x-media-types"][0]
        plan.append((role, media, chosen))
    return plan


ATTEMPT_INPUTS_MAX = 16


def role_count(input_schema, role):
    role_schema = input_schema["properties"][role]
    lower, upper = role_schema.get("minItems"), role_schema.get("maxItems")
    if (type(lower) is not int or type(upper) is not int
            or not 0 <= lower <= upper or lower > ATTEMPT_INPUTS_MAX):
        raise ValueError("input role has unsupported multiplicity")
    return min(upper, max(1, lower))


def multiplicity_vectors(input_schema, available, chosen):
    """Use role limits and the part-set attempt limit independently."""
    properties = input_schema["properties"]
    for role, members in chosen.items():
        lower = properties[role]["minItems"]
        upper = properties[role]["maxItems"]
        if lower > 0:
            yield f"below_role_minimum:{role}", dict(chosen, **{role: members[:lower - 1]})
        if upper <= ATTEMPT_INPUTS_MAX:
            yield f"above_role_maximum:{role}", dict(chosen, **{role: [members[0]] * (upper + 1)})
    combined = dict(chosen)
    count = sum(map(len, combined.values()))
    for role, members in available.items():
        if not members:
            continue
        existing = combined.get(role, [])
        capacity = min(properties[role]["maxItems"],
                       len(existing) + ATTEMPT_INPUTS_MAX + 1 - count)
        if len(existing) < capacity:
            combined[role] = list(existing) + [members[0]] * (capacity - len(existing))
            count += capacity - len(existing)
        if count == ATTEMPT_INPUTS_MAX + 1:
            yield "above_aggregate_maximum", combined
            break


def _valid_number(spec):
    low, high = spec.get("minimum"), spec.get("maximum")
    if low is None and high is None:
        return 1
    if low is None:
        return high
    return low + 2 if high is None or low + 2 <= high else low


def valid_parameters(parameter_schema):
    """Required parameters only; declared defaults are left to the engine."""
    values = {}
    for name in parameter_schema.get("required", []):
        values[name] = _parameter_example(parameter_schema["properties"][name])
    return values


def _parameter_example(spec):
    if "enum" in spec:
        return spec["enum"][0]
    if spec.get("type") in ("integer", "number"):
        return _valid_number(spec)
    if spec.get("type") == "boolean":
        return False
    if spec.get("type") == "string" and "pattern" not in spec:
        size = spec.get("minLength", 0)
        if size <= 4096:
            return "x" * size
    raise ValueError("parameter has no generic valid value")


def _numeric_extreme(spec, upper, alternative):
    if "enum" in spec:
        values = [value for value in spec["enum"] if type(value) in (int, float)]
        return (max(values) if upper else min(values)) if values else None
    if spec.get("type") not in ("integer", "number"):
        return None
    low, high = spec.get("minimum"), spec.get("maximum")
    value = high if upper else low
    if value is None:
        value = alternative
        if low is not None:
            value = max(low, value)
        if high is not None:
            value = min(high, value)
    if spec["type"] == "integer":
        value = int(value)
    return value


def _materialize(field, chosen, values, available, properties):
    scope, name = field.split(".", 1)
    if scope == "inputs" and name in available:
        chosen[name] = available[name]
    elif scope == "parameters" and name in properties:
        if "default" not in properties[name] and name not in values:
            values[name] = _parameter_example(properties[name])
    else:
        raise ValueError("constraint field is not declared")


def nominal_request(available, input_schema, parameter_schema, constraints):
    """Choose reproducible valid controls without including unrelated optional roles."""
    chosen = {role: available[role] for role in input_schema.get("required", [])}
    values = valid_parameters(parameter_schema)
    properties = parameter_schema["properties"]

    def present(field):
        scope, name = field.split(".", 1)
        return (name in chosen if scope == "inputs" else
                name in values or "default" in properties[name])

    # Requires can form chains. Each pass can only add fields.
    for _ in range(len(constraints) + 1):
        before = len(chosen) + len(values)
        for constraint in constraints:
            fields = constraint["fields"]
            if constraint["kind"] == "alignment":
                for field in fields:
                    _materialize(field, chosen, values, available, properties)
            elif constraint["kind"] == "requires" and present(fields[0]):
                for field in fields[1:]:
                    _materialize(field, chosen, values, available, properties)
        if len(chosen) + len(values) == before:
            break
    for constraint in constraints:
        fields = constraint["fields"]
        if constraint["kind"] == "range_relation" and all(map(present, fields)):
            left, right = [field.split(".", 1)[1] for field in fields]
            low = values.get(left, properties[left].get("default"))
            high = values.get(right, properties[right].get("default"))
            if type(low) not in (int, float) or type(high) not in (int, float):
                raise ValueError("range relation has no numeric control")
            if low > high:
                values[left] = _numeric_extreme(properties[left], False, high)
                values[right] = _numeric_extreme(properties[right], True, low)
    return chosen, values


def constraint_vectors(kind, fields, available, chosen, values, parameter_schema,
                       required_roles=(), companions=False):
    """Isolate every independently violable operand or pair, within a fixed bound."""
    parameters = parameter_schema["properties"]
    chosen, values = dict(chosen), dict(values)

    def fixed(field):
        scope, name = field.split(".", 1)
        if scope == "inputs":
            return name in required_roles
        return name in parameter_schema.get("required", []) or "default" in parameters[name]

    def omit(field, requested, settings):
        scope, name = field.split(".", 1)
        (requested if scope == "inputs" else settings).pop(name, None)

    if kind == "requires":
        optional = [field for field in fields[1:] if not fixed(field)]
        if len(optional) > CONSTRAINT_VECTORS_MAX:
            raise ValueError("requires constraint exceeds the conformance vector limit")
        for field in fields:
            _materialize(field, chosen, values, available, parameters)
        for missing in optional:
            requested, settings = dict(chosen), dict(values)
            omit(missing, requested, settings)
            negative = (f"missing:{missing}", requested, settings)
            yield (*negative, (dict(chosen), dict(values))) if companions else negative
    elif kind == "mutually_exclusive":
        compulsory = [field for field in fields if fixed(field)]
        if len(compulsory) > 1:
            raise ValueError("mutually exclusive constraint has multiple compulsory fields")
        if compulsory:
            pairs = [(compulsory[0], field) for field in fields if field != compulsory[0]]
            count = len(pairs)
        else:
            pairs = combinations(fields, 2)
            count = len(fields) * (len(fields) - 1) // 2
        if count > CONSTRAINT_VECTORS_MAX:
            raise ValueError("mutually exclusive constraint exceeds the conformance vector limit")
        for field in fields:
            if not fixed(field):
                omit(field, chosen, values)
        for left, right in pairs:
            requested, settings = dict(chosen), dict(values)
            _materialize(left, requested, settings, available, parameters)
            _materialize(right, requested, settings, available, parameters)
            negative = (f"pair:{left},{right}", requested, settings)
            if companions:
                control = (dict(requested), dict(settings))
                omit(right, *control)
                yield (*negative, control)
            else:
                yield negative
    elif kind == "range_relation":
        left, right = [field.split(".", 1)[1] for field in fields]
        low = _numeric_extreme(parameters[right], False, -1)
        high = _numeric_extreme(parameters[left], True, 1)
        if low is not None and high is not None and high <= low:
            high = _numeric_extreme(parameters[left], True, low + 1)
            low = _numeric_extreme(parameters[right], False, high - 1)
        if low is not None and high is not None and high > low:
            values[left], values[right] = high, low
            negative = ("reversed_bounds", chosen, values)
            if companions:
                valid_values = dict(values)
                valid_values[left] = _numeric_extreme(parameters[left], False, low)
                valid_values[right] = _numeric_extreme(parameters[right], True, high)
                if valid_values[left] is None or valid_values[right] is None or valid_values[left] > valid_values[right]:
                    raise ValueError("range relation has no valid companion")
                yield (*negative, (dict(chosen), valid_values))
            else:
                yield negative


def parameter_vectors(parameter_schema, base=None):
    """``[(name, parameters)]`` that a conforming engine must reject."""
    base = valid_parameters(parameter_schema) if base is None else base
    vectors = []
    for name in parameter_schema.get("required", []):
        if "default" not in parameter_schema["properties"][name]:
            vectors.append((f"missing:{name}", {k: v for k, v in base.items() if k != name}))
    for name, spec in parameter_schema.get("properties", {}).items():
        def variant(value, name=name):
            return dict(base, **{name: value})
        if "minimum" in spec:
            vectors.append((f"below_minimum:{name}", variant(spec["minimum"] - 1)))
        if "maximum" in spec:
            vectors.append((f"above_maximum:{name}", variant(spec["maximum"] + 1)))
        if spec.get("type") == "integer":
            vectors.append((f"not_integer:{name}", variant(_valid_number(spec) + 0.5)))
        if "enum" in spec:
            vectors.append((f"not_in_enum:{name}", variant(UNDECLARED)))
    vectors.append(("undeclared_parameter", dict(base, **{UNDECLARED: 1})))
    return vectors
