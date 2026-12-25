"""1日分のまとめ方（CVE でまとめる・続報・上限・同じ製品やベンダーのグループ）。"""
import tempfile
import unittest
from pathlib import Path

from helpers import entry, item, write_day

import entries as E

DAY = "2026-12-10"


def build(items, prev_doc=None, reported=None, max_entries=80, max_total=None, grouping=None):
    return E.build_day(DAY, items, prev_doc, reported or {}, max_entries, max_total, grouping)


def keys(entries):
    return [e["key"] for e in entries]


class GroupByCveTest(unittest.TestCase):
    def test_items_sharing_a_cve_become_one_entry(self):
        doc, todo = build([item("GHSA-1", cves=["CVE-1"]), item("JVNDB-1", "jvn", cves=["CVE-1", "CVE-2"]),
                           item("GHSA-2", cves=["CVE-2"]), item("GHSA-3", cves=["CVE-3"])])
        self.assertEqual(sorted(keys(doc["entries"])), ["CVE-1", "CVE-3"])
        e1 = next(e for e in doc["entries"] if e["key"] == "CVE-1")
        self.assertEqual(e1["cves"], ["CVE-1", "CVE-2"])
        self.assertEqual([s["id"] for s in e1["sources"]], ["JVNDB-1", "GHSA-1", "GHSA-2"])  # JVN を先に
        self.assertEqual(todo, doc["entries"])

    def test_item_without_cve_stands_alone(self):
        doc, _ = build([item("GHSA-1", cves=[]), item("GHSA-2", cves=[])])
        self.assertEqual(sorted(keys(doc["entries"])), ["GHSA-1", "GHSA-2"])


class FollowupTest(unittest.TestCase):
    REPORTED = {"CVE-1": {"date": "2026-12-01", "key": "CVE-1"}}

    def test_only_reported_cves_become_followup(self):
        doc, todo = build([item("GHSA-1", cves=["CVE-1"])], reported=self.REPORTED)
        self.assertEqual(doc["entries"], [])
        self.assertEqual(todo, [])
        self.assertEqual(doc["followups"][0]["original"], {"date": "2026-12-01", "key": "CVE-1", "cve": "CVE-1"})

    def test_new_cve_names_the_entry_and_keeps_reference(self):
        doc, _ = build([item("GHSA-1", cves=["CVE-1", "CVE-9"])], reported=self.REPORTED)
        e = doc["entries"][0]
        self.assertEqual(e["key"], "CVE-9")
        self.assertEqual(e["previous"], [{"date": "2026-12-01", "key": "CVE-1", "cve": "CVE-1"}])


class SameDayTest(unittest.TestCase):
    def test_adds_source_to_existing_entry(self):
        prev, _ = build([item("GHSA-1", cves=["CVE-1"], severity="medium")])
        doc, todo = build([item("GHSA-1", cves=["CVE-1"]), item("KEV-1", "kev", cves=["CVE-1"], severity=None)],
                          prev_doc=prev)
        self.assertEqual(todo, [])
        self.assertEqual(keys(doc["entries"]), ["CVE-1"])
        self.assertEqual([s["id"] for s in doc["entries"][0]["sources"]], ["KEV-1", "GHSA-1"])


class LimitTest(unittest.TestCase):
    def test_overflow_beyond_max_entries(self):
        doc, _ = build([item(f"G{i}", cves=[f"CVE-{i}"]) for i in range(3)], max_entries=2)
        self.assertEqual(len(doc["entries"]), 2)
        self.assertEqual(len(doc["overflow_entries"]), 1)

    def test_must_summarize_is_always_taken_first(self):
        items = [item("G1", cves=["CVE-1"]), item("G2", cves=["CVE-2"]),
                 item("K", "kev", cves=["CVE-3"], severity=None)]
        doc, _ = build(items, max_entries=1)
        self.assertEqual(keys(doc["entries"]), ["CVE-3"])
        self.assertEqual(sorted(keys(doc["overflow_entries"])), ["CVE-1", "CVE-2"])

    def test_higher_rank_is_kept(self):
        doc, _ = build([item("G1", cves=["CVE-1"], severity="high"),
                        item("G2", cves=["CVE-2"], severity="critical")], max_entries=1)
        self.assertEqual(keys(doc["entries"]), ["CVE-2"])  # critical は必ず要約する

    def test_max_total(self):
        p = ["npm:pkg"]
        doc, _ = build([item(f"G{i}", cves=[f"CVE-{i}"], products=p) for i in range(3)], max_total=2)
        self.assertEqual(len(doc["entries"]), 2)


class GroupingTest(unittest.TestCase):
    def test_same_product_counts_as_one(self):
        items = [item("G1", cves=["CVE-1"], products=["npm:a"]), item("G2", cves=["CVE-2"], products=["npm:a"]),
                 item("G3", cves=["CVE-3"], products=["npm:b"])]
        doc, _ = build(items, max_entries=1)
        self.assertEqual(sorted(keys(doc["entries"])), ["CVE-1", "CVE-2"])
        self.assertEqual(keys(doc["overflow_entries"]), ["CVE-3"])
        gid = doc["entries"][0]["group"]
        self.assertEqual({e["group"] for e in doc["entries"]}, {gid})
        self.assertEqual(doc["groups"][gid]["kind"], "product")
        self.assertIsNone(doc["groups"][gid]["summary"])

    def test_single_entry_is_not_grouped(self):
        doc, _ = build([item("G1", cves=["CVE-1"], products=["npm:a"])])
        self.assertNotIn("group", doc["entries"][0])
        self.assertEqual(doc["groups"], {})

    def test_entries_per_group(self):
        items = [item(f"G{i}", cves=[f"CVE-{i}"], products=["npm:a"]) for i in range(3)]
        doc, _ = build(items, grouping={"max_entries_per_group": 2})
        self.assertEqual(len(doc["entries"]), 2)
        self.assertEqual(len(doc["overflow_entries"]), 1)

    def test_vendor_bulk(self):
        items = [item(f"J{i}", "jvn", cves=[f"CVE-{i}"], products=[f"Acme P{i}"], vendors=["Acme"])
                 for i in range(3)]
        doc, _ = build(items, grouping={"vendor_min_products": 3})
        (gid, g), = doc["groups"].items()
        self.assertEqual(g["kind"], "vendor")
        self.assertEqual(g["product"], "Acme の製品")
        self.assertEqual(len([e for e in doc["entries"] if e.get("group") == gid]), 3)

    def test_vendor_below_threshold_is_not_bulk(self):
        items = [item(f"J{i}", "jvn", cves=[f"CVE-{i}"], products=[f"Acme P{i}"], vendors=["Acme"])
                 for i in range(2)]
        doc, _ = build(items, grouping={"vendor_min_products": 3})
        self.assertEqual(doc["groups"], {})

    def test_later_run_joins_existing_group(self):
        first, _ = build([item("G1", cves=["CVE-1"], products=["npm:a"]),
                          item("G2", cves=["CVE-2"], products=["npm:a"])])
        gid = first["entries"][0]["group"]
        doc, todo = build([item("G3", cves=["CVE-3"], products=["npm:a"])], prev_doc=first)
        self.assertEqual(todo[0]["group"], gid)


class AlertsTest(unittest.TestCase):
    def test_links_today_and_reported(self):
        doc, _ = build([item("G1", cves=["CVE-1"])])
        n = E.add_alerts(doc, [{"id": "A1", "cves": ["CVE-1", "CVE-0", "CVE-X"]}],
                         {"CVE-0": {"date": "2026-12-01", "key": "CVE-0"}})
        self.assertEqual(n, 1)
        self.assertEqual(doc["alerts"][0]["related"], [
            {"cve": "CVE-1", "date": DAY, "key": "CVE-1"},
            {"cve": "CVE-0", "date": "2026-12-01", "key": "CVE-0"},
        ])
        self.assertEqual(E.add_alerts(doc, [{"id": "A1", "cves": []}], {}), 0)  # 同じものは足さない


class FinalizeDocTest(unittest.TestCase):
    def test_items_for_vuln_check_local(self):
        doc, _ = build([item("G1", cves=["CVE-1"])], reported={"CVE-0": {"date": "2026-12-01", "key": "CVE-0"}})
        doc["followups"].append({"item": item("G0", cves=["CVE-0"], kev=True),
                                 "original": {"date": "2026-12-01", "key": "CVE-0", "cve": "CVE-0"}})
        doc["entries"][0]["summary"] = {"priority": "高", "title_ja": "t"}
        E.finalize_doc(doc)
        by_id = {i["id"]: i for i in doc["items"]}
        self.assertEqual(by_id["G1"]["_entry"], "CVE-1")
        self.assertEqual(by_id["G0"]["summary"]["priority"], "緊急")  # KEV
        self.assertEqual(by_id["G0"]["_followup"]["date"], "2026-12-01")

    def test_final_priority_for_each_item(self):
        doc, _ = build([item("G1", cves=["CVE-1"], severity="high"),
                        item("G2", cves=["CVE-2"], severity="medium", kev=True),
                        item("G3", cves=["CVE-3"], severity="low")], max_entries=1)
        # G2（KEV）だけを要約し、G1・G3 は要約なし
        doc["entries"][0]["summary"] = {"priority": "緊急", "title_ja": "t"}
        doc["followups"].append({"item": item("EPSS:CVE-0", "epss", cves=["CVE-0"], severity=None,
                                              priority_to="緊急"),
                                 "original": {"date": "2026-12-01", "key": "CVE-0", "cve": "CVE-0"}})
        E.finalize_doc(doc)
        by_id = {i["id"]: i for i in doc["items"] + doc["overflow_items"]}
        self.assertEqual(by_id["G2"]["priority"], "緊急")       # 要約の優先度
        self.assertEqual(by_id["G1"]["priority"], "中")         # 要約なしも同じ基準で決める
        self.assertEqual(by_id["G3"]["priority"], "低")
        self.assertEqual(by_id["EPSS:CVE-0"]["priority"], "緊急")  # EPSS の続報は上げた先
        self.assertNotIn("epss_raised", by_id["G1"])

    def test_epss_updates_raise_final_priority(self):
        doc, _ = build([item("G1", cves=["CVE-1"], severity="medium"),
                        item("G2", cves=["CVE-2"], severity="medium")], max_entries=1)
        doc["entries"][0]["summary"] = {"priority": "中", "title_ja": "t"}
        for e in doc["entries"] + doc["overflow_entries"]:
            e["updates"] = [{"date": "2026-12-11", "kind": "epss", "cve": e["key"], "priority_to": "緊急"}]
        E.finalize_doc(doc)
        for it in doc["items"] + doc["overflow_items"]:
            with self.subTest(it["id"]):
                self.assertEqual(it["priority"], "緊急")
                self.assertTrue(it["epss_raised"])
        self.assertEqual(doc["entries"][0]["summary"]["priority"], "中")  # 要約そのものは書き換えない


if __name__ == "__main__":
    unittest.main()


class NewsTest(unittest.TestCase):
    def test_add_news_keeps_only_listed_fields(self):
        doc, _ = build([])
        art = {"id": "https://n/1", "source": "jp", "source_name": "JP", "official": False, "title": "T",
               "url": "https://n/1",
               "published": "2026-12-10T09:00:00+09:00", "date": DAY, "excerpt": "本文の抜粋"}
        self.assertEqual(E.add_news(doc, [art]), 1)
        self.assertEqual(doc["news"], [{k: art[k] for k in E.NEWS_FIELDS}])
        self.assertNotIn("excerpt", doc["news"][0])  # RSS の抜粋は保存しない
        self.assertEqual(E.add_news(doc, [art]), 0)  # 同じものは足さない

    def test_add_news_to_old_doc_without_key(self):
        doc = {"date": DAY}
        self.assertEqual(E.add_news(doc, [{"id": "https://n/1"}]), 1)
        self.assertEqual(doc["news"][0]["id"], "https://n/1")

    def test_known_ids_include_news(self):
        with tempfile.TemporaryDirectory() as d:
            write_day(Path(d), {"date": "2026-12-09", "news": [{"id": "https://n/old"}]})
            write_day(Path(d), {"date": DAY, "news": [{"id": "https://n/today"}]})
            self.assertEqual(E.known_ids(Path(d), DAY), {"https://n/old"})  # 対象日の分は除く
