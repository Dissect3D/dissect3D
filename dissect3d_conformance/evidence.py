"""Kit-versioned evidence validity (FEAT-15 AC-08, MI-008).

Evidence keeps the kit version it was recorded under. Against another active
kit version its effect is explicit, never silently upgraded or erased:

* same version: ``valid``;
* same major, different minor: ``revalidation_required``;
* different major: ``invalidated``.

A minor or major *older* active kit is treated the same way as a newer one:
the active kit cannot vouch for checks it does not know.
"""

import re

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


def parse_kit_version(text):
    """Return ``(major, minor)`` for a strict ``major.minor`` string."""
    if not isinstance(text, str):
        raise ValueError("kit version must be a major.minor string")
    match = _VERSION.fullmatch(text)
    if match is None:
        raise ValueError("kit version must be a major.minor string")
    return int(match.group(1)), int(match.group(2))


def evaluate_evidence(recorded, active):
    recorded_version = parse_kit_version(recorded)
    active_version = parse_kit_version(active)
    if recorded_version == active_version:
        return "valid"
    if recorded_version[0] == active_version[0]:
        return "revalidation_required"
    return "invalidated"


def evidence_effect(recorded, active):
    return {
        "recorded_kit_version": recorded,
        "active_kit_version": active,
        "conformance_validity_effect": evaluate_evidence(recorded, active),
    }
