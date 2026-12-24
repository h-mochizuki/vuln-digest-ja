"""作り直しの前後を比べるスクリプト（.claude/skills/rebuild-digest/scripts/verify.py）。"""
import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from helpers import entry, item

import entries as E

PATH = Path(__file__).resolve().parent.parent / ".claude/skills/rebuild-digest/scripts/verify.py"
spec = importlib.util.spec_from_file_location("verify_rebuild", PATH)
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

IN, OUT = "2026-11-02", "2026-12-01"  # 期間内の日・期間外の日
REPORT = '| 区分 | 件数 |\n|---|---|\n| [新規](#list) | 1 |\n\n<h2 id="list">新規</h2>\n[x](#cve-1)\n<a id="cve-1"></a>\n'


def day(date, cve):
    doc = E.empty_doc(date)
    doc["entries"] = [entry(item(cve), summary={"title_ja": "題", "priority": "高", "generated": True})]
    doc["news"] = [{"id": "n1"}]
    return E.finalize_doc(doc)


class VerifyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.docs = {IN: day(IN, "CVE-1"), OUT: day(OUT, "CVE-2")}
        self.docs[IN]["entries"][0]["updates"] = [{"date": OUT, "kind": "epss", "cve": "CVE-1"}]

    def write(self, name, docs, report=REPORT):
        root = self.root / name
        (root / "data").mkdir(parents=True)
        (root / "docs/reports").mkdir(parents=True)
        for d, doc in docs.items():
            (root / "data" / f"{d}.json").write_text(json.dumps(doc), encoding="utf-8")
        (root / "docs/reports" / f"{IN}.md").write_text(report, encoding="utf-8")
        return root

    def problems(self, change=None, report=REPORT, **kw):
        after = copy.deepcopy(self.docs)
        if change:
            change(after)
        found, _ = V.verify(self.write("a", self.docs), self.write("b", after, report), "2026-11-01", "2026-11-30", **kw)
        return [p.split(":")[0] for p in found]

    def test_no_change_is_ok(self):
        self.assertEqual(self.problems(), [])

    def test_lost_item_and_update(self):
        self.assertEqual(self.problems(lambda d: d.update({IN: {**E.finalize_doc(E.empty_doc(IN)), "news": [{"id": "n1"}]}})),
                         ["消える項目", "消える EPSS の書き足し"])

    def test_fewer_news(self):
        self.assertEqual(self.problems(lambda d: d[IN].update(news=[])), ["ニュースが減る日"])

    def test_duplicated_item(self):
        def change(d):
            d[IN]["items"].append(copy.deepcopy(d[OUT]["items"][0]))
        self.assertEqual(self.problems(change), ["2日に重複する項目"])

    def test_changed_outside_period(self):
        self.assertEqual(self.problems(lambda d: d[OUT].update(overview="x")), ["期間外で変わる日"])

    def test_missing_summary(self):
        def change(d):
            d[IN]["entries"][0]["summary"]["generated"] = False
        self.assertEqual(self.problems(change), ["要約の抜け"])

    def test_missing_summary_is_ignored_in_dry_run(self):
        def change(d):
            d[IN]["entries"][0]["summary"]["generated"] = False
        self.assertEqual(self.problems(change, summaries=False), [])

    def test_broken_links_and_order(self):
        self.assertEqual(self.problems(report=REPORT.replace('<a id="cve-1"></a>', "")), ["リンク切れ"])
        self.assertEqual(V.check_reports(self.write("c", self.docs, REPORT + '<h2 id="news">x</h2>'))[1], [IN])


if __name__ == "__main__":
    unittest.main()
