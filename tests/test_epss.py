"""EPSS の段階と、以前に載せた項目の EPSS が上がったときの続報。"""
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from helpers import LEVEL1, LEVEL2, entry, item, write_day

import entries as E
import epss as P


class LevelTest(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(P.level(None), 0)
        self.assertEqual(P.level(LEVEL1["min"] - 0.001), 0)
        self.assertEqual(P.level(LEVEL1["min"]), 1)
        self.assertEqual(P.level(LEVEL2["min"]), 2)
        self.assertIsNone(P.level_priority(0))
        self.assertEqual(P.level_priority(2), LEVEL2["priority"])

    def test_best_and_annotate(self):
        data = {"scores": {"CVE-1": (0.02, 0.5), "CVE-2": (0.3, 0.9)}, "score_date": "2026-12-09"}
        self.assertEqual(P.best(["CVE-1", "CVE-2", "CVE-3"], data)["cve"], "CVE-2")
        self.assertIsNone(P.best(["CVE-3"], data))
        items = [item("A", cves=["CVE-1"]), item("B", cves=["CVE-3"])]
        P.annotate(items, data)
        self.assertEqual(items[0]["extra"]["epss"]["score"], 0.02)
        self.assertNotIn("epss", items[1]["extra"])


class FollowupTest(unittest.TestCase):
    OLD_DAY, DAY = "2026-12-01", "2026-12-10"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name)
        old = E.empty_doc(self.OLD_DAY)
        old["epss"] = {"model_version": "v1"}
        old["entries"] = [entry(item("G1", cves=["CVE-1"], severity="medium", epss=0.01),
                                summary={"priority": "中", "generated": True}),
                          entry(item("K1", "kev", cves=["CVE-2"], severity=None, epss=0.01))]
        write_day(self.data_dir, old)

    def tearDown(self):
        self.tmp.cleanup()

    def scores(self, score, model="v1"):
        return {"scores": {"CVE-1": (score, 0.99), "CVE-2": (0.99, 0.99)}, "score_date": "2026-12-09",
                "model_version": model}

    def test_raised_level_becomes_followup(self):
        doc = E.empty_doc(self.DAY)
        self.assertEqual(E.add_epss_followups(doc, self.data_dir, self.scores(LEVEL2["min"])), 1)
        (f,) = doc["followups"]  # KEV 掲載済みの CVE-2 は見張らない
        self.assertEqual(f["original"], {"date": self.OLD_DAY, "key": "CVE-1", "cve": "CVE-1"})
        self.assertEqual(f["item"]["extra"]["priority_from"], "中")
        self.assertEqual(f["item"]["extra"]["priority_to"], LEVEL2["priority"])
        self.assertEqual(f["item"]["extra"]["level"], 2)

    def test_same_level_is_not_followup(self):
        doc = E.empty_doc(self.DAY)
        self.assertEqual(E.add_epss_followups(doc, self.data_dir, self.scores(LEVEL1["min"] - 0.001)), 0)

    def test_model_change_rebaselines_instead(self):
        doc = E.empty_doc(self.DAY)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(E.add_epss_followups(doc, self.data_dir, self.scores(LEVEL2["min"], model="v2")), 0)
        self.assertEqual(doc["followups"], [])
        self.assertEqual(doc["epss"]["rebaseline"], {f"{self.OLD_DAY}|CVE-1": 2})

    def test_updates_are_written_back_once_and_removable(self):
        doc = E.empty_doc(self.DAY)
        E.add_epss_followups(doc, self.data_dir, self.scores(LEVEL1["min"]))
        self.assertEqual(E.apply_followup_updates(doc, self.data_dir), [self.OLD_DAY])
        E.apply_followup_updates(doc, self.data_dir)  # 2回目は足さない
        old = E.json.loads((self.data_dir / f"{self.OLD_DAY}.json").read_text(encoding="utf-8"))
        (u,) = old["entries"][0]["updates"]
        self.assertEqual((u["date"], u["level"], u["priority_to"]), (self.DAY, 1, LEVEL1["priority"]))
        # 照合用の items にも反映する（vuln-check-local は priority をそのまま使う）
        g1 = next(i for i in old["items"] if i["id"] == "G1")
        self.assertEqual((g1["priority"], g1.get("epss_raised")), (LEVEL1["priority"], True))

        # 続報を出したあとは、その段階を通知済みとして扱う
        write_day(self.data_dir, E.finalize_doc(doc))
        later = E.empty_doc("2026-12-11")
        self.assertEqual(E.add_epss_followups(later, self.data_dir, self.scores(LEVEL1["min"])), 0)

        self.assertEqual(E.remove_updates_since(self.data_dir, self.DAY), [self.OLD_DAY])
        old = E.json.loads((self.data_dir / f"{self.OLD_DAY}.json").read_text(encoding="utf-8"))
        self.assertNotIn("updates", old["entries"][0])
        g1 = next(i for i in old["items"] if i["id"] == "G1")
        self.assertEqual((g1["priority"], g1.get("epss_raised")), ("中", None))


if __name__ == "__main__":
    unittest.main()
