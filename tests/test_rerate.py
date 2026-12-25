"""過去の日の優先度の決め直し（保存済みの情報だけを使う）。"""
import copy
import unittest

from helpers import LEVEL1, entry, item

import entries as E
import rerate as T

OLD, MID, NEW = "2026-12-01", "2026-12-10", "2026-12-26"


def followup(source, cve, **extra):
    f = item(f"{source}:{cve}", source, cves=[cve], severity=None)
    f["extra"] = extra
    return {"item": f, "original": {"date": OLD, "key": cve, "cve": cve}}


class RerateTest(unittest.TestCase):
    def setUp(self):
        old = E.empty_doc(OLD)
        old["entries"] = [entry(item(c), summary={"priority": "高", "title_ja": c, "generated": True})
                          for c in ("CVE-1", "CVE-2", "CVE-3")]
        old["overflow_entries"] = [entry(item("CVE-4"))]
        old["entries"][0]["updates"] = [{"date": MID, "kind": "epss", "cve": "CVE-1", "score": 0.2, "percentile": 0.9,
                                         "level": 1, "priority_from": "高", "priority_to": "高"}]
        mid = E.empty_doc(MID)
        mid["followups"] = [
            followup("epss", "CVE-1", epss={"cve": "CVE-1", "score": 0.2, "percentile": 0.9}, level=1,
                     priority_from="高", priority_to="高"),
            followup("kev", "CVE-2"), followup("jvn", "CVE-3")]
        new = E.empty_doc(NEW)
        for d in (old, mid):
            del d["priority_rule"]
        new["entries"] = [entry(item("CVE-9"), summary={"priority": "緊急", "title_ja": "t"})]
        self.docs = {d["date"]: E.finalize_doc(d) for d in (old, mid, new)}

    def test_rerates_only_old_rule_days(self):
        new = copy.deepcopy(self.docs[NEW])
        self.assertEqual(T.rerate(self.docs), {OLD, MID})
        self.assertEqual(self.docs[NEW], new)
        self.assertEqual([e["summary"]["priority"] for e in self.docs[OLD]["entries"]], ["中"] * 3)
        self.assertEqual(self.docs[OLD]["entries"][0]["summary"]["title_ja"], "CVE-1")
        self.assertEqual(self.docs[OLD]["priority_rule"], E.PRIORITY_RULE)

    def test_followups_raise_from_new_priority(self):
        T.rerate(self.docs)
        prio = {i["id"]: i["priority"] for i in self.docs[OLD]["items"] + self.docs[OLD]["overflow_items"]}
        self.assertEqual(prio, {"CVE-1": LEVEL1["priority"], "CVE-2": "緊急", "CVE-3": "中", "CVE-4": "中"})
        ex = self.docs[MID]["followups"][0]["item"]["extra"]
        self.assertEqual((ex["priority_from"], ex["priority_to"]), ("中", LEVEL1["priority"]))
        (u,) = self.docs[OLD]["entries"][0]["updates"]
        self.assertEqual((u["priority_from"], u["priority_to"], u["score"]), ("中", LEVEL1["priority"], 0.2))

    def test_second_run_changes_nothing(self):
        T.rerate(self.docs)
        after = copy.deepcopy(self.docs)
        self.assertEqual(T.rerate(self.docs), set())
        self.assertEqual(self.docs, after)

    def test_stops_if_an_update_would_be_lost(self):
        self.docs[MID]["followups"] = []
        with self.assertRaises(RuntimeError):
            T.rerate(self.docs)


if __name__ == "__main__":
    unittest.main()
