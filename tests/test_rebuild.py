"""過去のまとめの作り直し（通信も Claude も使わない部分）。"""
import json
import tempfile
import unittest
from pathlib import Path

from helpers import LEVEL1, LEVEL2, entry, item, write_day

import entries as E
import rebuild as B


class JvnYearsTest(unittest.TestCase):
    def test_includes_two_previous_years(self):
        self.assertEqual(list(B.jvn_years("2026-11-01", "2026-11-30")), [2024, 2025, 2026])
        self.assertEqual(list(B.jvn_years("2026-12-20", "2027-01-05")), [2024, 2025, 2026, 2027])


class ReapplyLaterUpdatesTest(unittest.TestCase):
    BEFORE, REBUILT, LATER = "2026-10-31", "2026-11-02", "2026-12-17"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name)
        for day, cve in ((self.BEFORE, "CVE-1"), (self.REBUILT, "CVE-2")):
            doc = E.empty_doc(day)
            doc["epss"] = {"model_version": "v1"}
            doc["entries"] = [entry(item(cve, severity="medium", epss=0.01),
                                    summary={"priority": "中", "generated": True})]
            write_day(self.data_dir, doc)
        later = E.empty_doc(self.LATER)
        E.add_epss_followups(later, self.data_dir, {
            "scores": {"CVE-1": (LEVEL1["min"], 0.9), "CVE-2": (LEVEL2["min"], 0.9)},
            "score_date": "2026-12-16", "model_version": "v1"})
        self.assertEqual(len(later["followups"]), 2)
        write_day(self.data_dir, later)

    def load(self, day):
        return json.loads((self.data_dir / f"{day}.json").read_text(encoding="utf-8"))

    def test_restores_updates_only_in_period(self):
        self.assertEqual(B.reapply_later_updates(self.data_dir, "2026-11-01", "2026-11-30"), [self.REBUILT])
        doc = self.load(self.REBUILT)
        (u,) = doc["entries"][0]["updates"]
        self.assertEqual((u["date"], u["cve"], u["priority_to"]), (self.LATER, "CVE-2", LEVEL2["priority"]))
        self.assertEqual((doc["items"][0]["priority"], doc["items"][0]["epss_raised"]), (LEVEL2["priority"], True))
        self.assertNotIn("updates", self.load(self.BEFORE)["entries"][0])

    def test_running_twice_does_not_duplicate(self):
        for _ in range(2):
            B.reapply_later_updates(self.data_dir, "2026-11-01", "2026-11-30")
        self.assertEqual(len(self.load(self.REBUILT)["entries"][0]["updates"]), 1)

    def test_ignores_followups_inside_period(self):
        self.assertEqual(B.reapply_later_updates(self.data_dir, "2026-11-01", self.LATER), [])

    def test_updates_after_period_are_kept(self):
        """作り直す期間より後の続報は、期間より前の日の項目から消さない。"""
        E.apply_followup_updates(self.load(self.LATER), self.data_dir)
        self.assertEqual(E.remove_updates_since(self.data_dir, "2026-11-01", "2026-11-30"), [])
        self.assertEqual(len(self.load(self.BEFORE)["entries"][0]["updates"]), 1)


class SaveSsvcFollowupsTest(unittest.TestCase):
    def test_keeps_only_followups_to_days_before_period(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, path = Path(tmp), Path(tmp) / "cache" / "ssvc.json"
            doc = E.empty_doc("2026-12-10")

            def followup(source, day):
                return {"item": item(f"{source}-{day}", source), "original": {"date": day, "key": "K", "cve": "CVE-1"}}
            doc["followups"] = [followup("ssvc", "2026-12-01"), followup("ssvc", "2026-12-09"), followup("jvn", "2026-12-01")]
            write_day(data_dir, doc)
            B.save_ssvc_followups(data_dir, ["2026-12-09", "2026-12-10", "2026-12-11"], path)
            kept = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual({d: [f["item"]["id"] for f in fs] for d, fs in kept.items()},
                             {"2026-12-10": ["ssvc-2026-12-01"]})


if __name__ == "__main__":
    unittest.main()
