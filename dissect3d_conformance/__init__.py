"""Dissect3D model conformance kit (FEAT-15 C-05).

Runs a support definition, runtime profile and Python adapter through the real
test-support engine host, shared adapter host, public API and CLI enrollment,
then reports pass/fail for the eight mandatory checks. Test support only: a
passing report is conformance evidence for that exact configuration, not
production support or hardware validation.
"""

KIT_VERSION = "1.1"
REPORT_VERSION = "1.0"
CHECK_IDS = (
    "protocol_legality_and_wire_fixtures",
    "declaration_validity",
    "admission_rejection",
    "offline_network_denied",
    "cancellation_and_cleanup",
    "part_set_validation",
    "undeclared_fallback_disabled",
    "provenance_completeness",
)
