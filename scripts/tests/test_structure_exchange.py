import json
import unittest

from scripts.structure_exchange import SCHEMA, from_csv, to_csv, unique


class StructureExchangeTests(unittest.TestCase):
    def setUp(self):
        self.doc = dict(schema=SCHEMA, build="a" * 64, provider="example", version="1.2",
                        notes=[dict(kind="call", caller=16, callee=32),
                               dict(kind="write", function=16, field="Record+0x4:u32"),
                               dict(kind="read", function=32, field="Record+0x4:u32")])

    def test_round_trip(self):
        self.assertEqual(from_csv(to_csv(self.doc)), self.doc)
        context = {"schema": "sledgehammer.context/1", "neighborhood": {"exchange": self.doc}}
        self.assertEqual(from_csv(to_csv(context)), self.doc)

    def test_mixed_and_invalid_fields(self):
        text = to_csv(self.doc)
        for old, new in [("example", "other"), ("a"*64, "b"*64), ("0x10", "0x0"),
                         ("0x10", "0x100000000"), ("call", "execute"),
                         ("Record", "=Record"), ("u32", "f32")]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                from_csv(text.replace(old, new, 1))

    def test_duplicate_or_unknown_fields(self):
        with self.assertRaises(ValueError):
            json.loads('{"build":1,"build":2}', object_pairs_hook=unique)
        self.doc["notes"][0]["signature"] = "unsupported"
        with self.assertRaises(ValueError):
            to_csv(self.doc)
