"""以前に載せた項目に、SSVC の PoC 公開・悪用確認や KEV への追加が後から付いたときの続報。"""
import json
import tempfile
import unittest
from pathlib import Path

from helpers import entry, item, write_day

import entries as E

REMOTE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def ssvc(cve, exploitation="none", automatable="no", impact="partial"):
    return {"cve": cve, "exploitation": exploitation, "automatable": automatable, "technical_impact": impact,
            "date": "2026-12-09"}


class SsvcFollowupTest(unittest.TestCase):
    OLD_DAY, DAY, NEXT = "2026-12-01", "2026-12-10", "2026-12-11"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name)
        self.old = E.empty_doc(self.OLD_DAY)
        self.old["entries"] = [
            entry(item("CVE-1", cvss_vector=REMOTE), summary={"priority": "中", "generated": True}),
            entry(item("CVE-POC", ssvc="poc"), summary={"priority": "高", "generated": True}),
            entry(item("CVE-KEV", kev=True), summary={"priority": "緊急", "generated": True}),
            entry(item("CVE-ACTIVE", ssvc="active"), summary={"priority": "緊急", "generated": True})]
        self.old["overflow_entries"] = [entry(item("CVE-OVER"))]
        write_day(self.data_dir, E.finalize_doc(self.old))

    def load(self, day):
        return json.loads((self.data_dir / f"{day}.json").read_text(encoding="utf-8"))

    def run_day(self, day, found, days=14, doc=None):
        doc = doc or E.empty_doc(day)
        E.add_ssvc_followups(doc, E.ssvc_tracking(self.data_dir, day, days), {v["cve"]: v for v in found})
        return doc

    def changes(self, doc):
        return [(f["original"]["key"], f["item"]["extra"]["priority_from"], f["item"]["extra"]["priority_to"])
                for f in doc["followups"]]

    def test_tracks_only_what_can_advance(self):
        keys = {t["key"] for t in E.ssvc_tracking(self.data_dir, self.DAY, 14)}
        self.assertEqual(keys, {"CVE-1", "CVE-POC", "CVE-OVER"})
        self.assertEqual(E.ssvc_tracking(self.data_dir, self.DAY, 8), [])  # 見張る期間を過ぎた

    def test_poc_and_active(self):
        doc = self.run_day(self.DAY, [ssvc("CVE-1", "poc"), ssvc("CVE-OVER", "active"), ssvc("CVE-POC", "poc")])
        self.assertEqual(self.changes(doc), [("CVE-OVER", "中", "緊急"), ("CVE-1", "中", "高")])  # 悪用確認が先

    def test_poc_to_active(self):
        self.assertEqual(self.changes(self.run_day(self.DAY, [ssvc("CVE-POC", "active")])), [("CVE-POC", "高", "緊急")])

    def test_none_is_not_followup(self):
        self.assertEqual(self.run_day(self.DAY, [ssvc("CVE-1"), ssvc("CVE-OVER")])["followups"], [])

    def test_mass_exploitable_only_when_priority_rises(self):
        found = [ssvc("CVE-1", automatable="yes", impact="total"), ssvc("CVE-OVER", automatable="yes", impact="total")]
        self.assertEqual(self.changes(self.run_day(self.DAY, found)), [("CVE-1", "中", "高")])  # CVE-OVER は攻撃条件が不明

    def test_old_rule_entry_is_never_lowered(self):
        del self.old["priority_rule"]
        self.old["entries"][0]["summary"]["priority"] = "緊急"
        write_day(self.data_dir, self.old)
        doc = self.run_day(self.DAY, [ssvc("CVE-1", "poc"), ssvc("CVE-OVER", automatable="yes", impact="total")])
        self.assertEqual(self.changes(doc), [("CVE-1", "緊急", "緊急")])

    def test_skips_cve_added_to_kev_the_same_day(self):
        doc = E.empty_doc(self.DAY)
        doc["followups"] = [{"item": item("CVE-1", "kev"), "original": {"date": self.OLD_DAY, "key": "CVE-1", "cve": "CVE-1"}}]
        self.assertEqual(len(self.run_day(self.DAY, [ssvc("CVE-1", "active")], doc=doc)["followups"]), 1)

    def test_written_back_and_not_repeated(self):
        found = [ssvc("CVE-1", "poc"), ssvc("CVE-OVER", "poc")]
        doc = E.finalize_doc(self.run_day(self.DAY, found))
        write_day(self.data_dir, doc)
        for _ in range(2):
            E.apply_followup_updates(doc, self.data_dir)
        old = self.load(self.OLD_DAY)
        (u,) = old["entries"][0]["updates"]
        self.assertEqual((u["kind"], u["priority_from"], u["priority_to"]), ("ssvc", "中", "高"))
        prio = {i["id"]: (i["priority"], i.get("epss_raised")) for i in old["items"] + old["overflow_items"]}
        self.assertEqual((prio["CVE-1"], prio["CVE-OVER"]), (("高", None), ("高", None)))
        self.assertEqual(old["entries"][0]["summary"]["priority"], "中")

        self.assertEqual(self.run_day(self.NEXT, found)["followups"], [])                 # 翌日は繰り返さない
        self.assertEqual(self.changes(self.run_day(self.DAY, found)), self.changes(doc))  # 同じ日の作り直しは同じ結果
        self.assertEqual(self.run_day("2026-12-05", found)["followups"], [])              # 前の日を作り直しても二重に出さない
        self.assertEqual(self.changes(self.run_day(self.NEXT, [ssvc("CVE-1", "active")])), [("CVE-1", "高", "緊急")])

    def test_kev_followup_raises_original(self):
        doc = E.empty_doc(self.DAY)
        doc["followups"] = [{"item": item("CVE-1", "kev", severity=None),
                             "original": {"date": self.OLD_DAY, "key": "CVE-1", "cve": "CVE-1"}}]
        write_day(self.data_dir, E.finalize_doc(doc))
        self.assertEqual(E.apply_followup_updates(doc, self.data_dir), [self.OLD_DAY])
        old = self.load(self.OLD_DAY)
        self.assertEqual(old["entries"][0]["updates"], [
            {"date": self.DAY, "kind": "kev", "cve": "CVE-1", "priority_from": "中", "priority_to": "緊急"}])
        self.assertEqual(next(i for i in old["items"] if i["id"] == "CVE-1")["priority"], "緊急")
        self.assertNotIn("CVE-1", {t["key"] for t in E.ssvc_tracking(self.data_dir, self.NEXT, 14)})


if __name__ == "__main__":
    unittest.main()
