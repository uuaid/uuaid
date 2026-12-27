"""Check this package against results from the reference implementation (@uuaid/core)."""

import json
import unittest
from pathlib import Path

import uuaid

DATA = json.loads((Path(__file__).parent / "vectors.json").read_text(encoding="utf-8"))


class VectorTests(unittest.TestCase):
    def test_lists_match_reference(self):
        self.assertEqual(list(uuaid.OBJECT_TYPES), DATA["objectTypes"])
        self.assertEqual(list(uuaid.SUBJECT_CLASSES), DATA["subjectClasses"])

    def test_vectors(self):
        self.assertGreater(len(DATA["vectors"]), 50)
        for vector in DATA["vectors"]:
            value, expected = vector["input"], vector["parsed"]
            with self.subTest(value=value):
                self.assertEqual(uuaid.is_valid(value), vector["valid"])
                if not vector["valid"]:
                    with self.assertRaises(uuaid.InvalidUuaid):
                        uuaid.parse(value)
                    continue
                parsed = uuaid.parse(value)
                self.assertEqual(parsed.profile, expected["profile"])
                if expected["profile"] == "compact":
                    self.assertEqual(
                        (parsed.namespace, parsed.object_type, parsed.uuid),
                        (expected["namespace"], expected["objectType"], expected["uuid"]),
                    )
                else:
                    self.assertEqual(
                        (parsed.subject_class, parsed.jurisdiction, parsed.namespace, parsed.local_id),
                        (expected["subjectClass"], expected["jurisdiction"], expected["namespace"], expected["localId"]),
                    )

    def test_non_string(self):
        self.assertFalse(uuaid.is_valid(None))


if __name__ == "__main__":
    unittest.main()
