import unittest

from dissect3d_conformance import wire_schema


class WireSchemaEndAnchorTests(unittest.TestCase):
    def test_pinned_patterns_use_whole_string_anchors(self):
        def patterns(node):
            if isinstance(node, dict):
                if isinstance(node.get("pattern"), str):
                    yield node["pattern"]
                for child in node.values():
                    yield from patterns(child)
            elif isinstance(node, list):
                for child in node:
                    yield from patterns(child)

        for name in wire_schema.PINNED:
            for pattern in patterns(wire_schema.load(name)):
                with self.subTest(name=name, pattern=pattern):
                    self.assertTrue(pattern.startswith("^"))
                    self.assertTrue(pattern.endswith("$"))
                    if "|" in pattern:
                        self.assertEqual(name, wire_schema.ATTEMPT_OBSERVATION)
                        self.assertEqual(pattern, r"^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$")

    def test_observation_task_version_requires_both_complete_parts(self):
        version = wire_schema.load(wire_schema.ATTEMPT_OBSERVATION)["$defs"]["MajorMinor"]
        for value in ("0.0", "1.2", "99999.99999"):
            self.assertEqual(wire_schema.validate(value, version), [])
        for value in ("0", "01.1", "x1.2", "1.2\n", "1.\u20282", "100000.1"):
            self.assertTrue(wire_schema.validate(value, version), value)

    def test_unanchored_patterns_can_match_a_substring(self):
        self.assertEqual(wire_schema.validate("prefix-token-suffix", {"pattern": "token"}), [])

    def test_worker_ids_must_end_after_the_last_hex_digit(self):
        command_id = "cmd_" + "c" * 32
        envelope = {
            "protocol_version": "d3d-worker/1",
            "session_id": "ses_" + "a" * 32,
            "message_id": "msg_" + "b" * 32,
            "payload": {},
        }
        for kind, field in (("ping", "command_id"), ("pong", "in_reply_to")):
            frame = dict(envelope, kind=kind, **{field: command_id})
            self.assertEqual(wire_schema.validate_named(frame, wire_schema.WORKER), [])
            for ending in ("\n", "\r", "\r\n", "\u2028", "\u2029"):
                with self.subTest(kind=kind, ending=ending):
                    frame[field] = command_id + ending
                    self.assertTrue(wire_schema.validate_named(frame, wire_schema.WORKER))
