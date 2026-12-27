"""Checks for the pilot harness. Synthetic rows here are never exported as Agent data."""

import copy
import os
import statistics
import tempfile
import unittest
from pathlib import Path

import pilot


class PilotTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name) / "pilot"
        pilot.prepare(cls.root, os.environ.get("AEGIS_CLI", "aegis"), 23)
        cls.plan = pilot.load(cls.root / "plan.json")
        cls.blank = pilot.load(cls.root / "responses.template.json")

    def setUp(self):
        self.rows = copy.deepcopy(self.blank)
        for i, (row, t) in enumerate(zip(self.rows, self.plan["trials"], strict=True)):
            row.update(
                settings="test",
                session=f"mock{i}",
                elapsed_ms=100,
                files_read=["deployment.json"],
                outcome="answered",
                read_aegis=t["arm"] == "B",
                new=list(t["new"]),
                incomplete=list(t["incomplete"]),
            )

    def test_isolation_and_pairs(self):
        trials = self.plan["trials"]
        self.assertEqual(sum(t["arm"] == "A" for t in trials[::2]), 4)
        for a, b in zip(trials[::2], trials[1::2], strict=True):
            self.assertEqual(a["case"], b["case"])
            self.assertNotEqual(a["arm"], b["arm"])
            roots = [self.root / "cards" / t["id"] for t in (a, b)]
            for t, root in zip((a, b), roots, strict=True):
                self.assertEqual((root / "aegis.json").exists(), t["arm"] == "B")
                self.assertFalse((root / "repo" / ".git").exists())
                self.assertFalse((root / "plan.json").exists())
            for name in ("TASK.md", "diff.patch"):
                self.assertEqual(
                    (roots[0] / name).read_bytes(), (roots[1] / name).read_bytes()
                )
            self.assertEqual(
                pilot.digest(roots[0] / "repo"), pilot.digest(roots[1] / "repo")
            )

    def test_costs(self):
        for row in self.rows:
            if row["read_aegis"]:
                row["files_read"] += ["app/theme.py"] * 2
        s = pilot.score(self.root, self.rows)["summary"]
        self.assertEqual((s["correct_A"], s["correct_B"], s["B_read_aegis"]), (8, 8, 8))
        self.assertEqual(s["unrelated"]["median_B_minus_A"], 1)
        self.assertEqual(
            s["total_ms"]["median_B_minus_A"],
            statistics.median(
                t["scan_ms"] for t in self.plan["trials"] if t["arm"] == "B"
            ),
        )
        self.assertIsNone(s["tokens"]["median_B_minus_A"])

    def test_multiplicity_and_incompleteness(self):
        for t, row in zip(self.plan["trials"], self.rows, strict=True):
            if t["case"] == "two" and t["arm"] == "A":
                row["new"].pop()
            if t["case"] == "mixed" and t["arm"] == "B":
                row["incomplete"] = []
        s = pilot.score(self.root, self.rows)["summary"]
        self.assertEqual((s["wins_B"], s["losses_B"]), (1, 1))

    def test_timeout_not_a_correct_negative(self):
        next(r for r in self.rows if not r["new"])["outcome"] = "timeout"
        s = pilot.score(self.root, self.rows)["summary"]
        self.assertEqual(s["correct_A"] + s["correct_B"], 15)

    def test_no_partial_or_fabricated_costs(self):
        for rows in [self.blank, self.rows[:-1], self.rows[::-1]]:
            with self.assertRaises(ValueError):
                pilot.score(self.root, rows)
        for key, bad in [
            ("elapsed_ms", True),
            ("tokens", -1),
            ("session", "mock1"),
            ("settings", "other"),
            ("files_read", ["unknown.py"]),
        ]:
            with self.subTest(key=key):
                broken = copy.deepcopy(self.rows)
                broken[0][key] = bad
                with self.assertRaises(ValueError):
                    pilot.score(self.root, broken)

    def test_contaminated_arm(self):
        next(r for r in self.rows if not r["read_aegis"])["read_aegis"] = True
        with self.assertRaises(ValueError):
            pilot.score(self.root, self.rows)

    def test_card_modified(self):
        extra = self.root / "cards" / self.rows[0]["id"] / "extra.txt"
        extra.touch()
        try:
            with self.assertRaises(ValueError):
                pilot.score(self.root, self.rows)
        finally:
            extra.unlink()


if __name__ == "__main__":
    unittest.main()
