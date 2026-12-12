import unittest

from dissect3d_conformance import wire_schema


class WireSchemaEndAnchorTests(unittest.TestCase):
    def test_pinned_patterns_are_anchored_without_alternation(self):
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
                    self.assertNotIn("|", pattern)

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
