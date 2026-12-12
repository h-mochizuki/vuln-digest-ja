"""Claude の要約の受け取り（検証・入れ込み・引き継ぎ）。"""
import unittest

from helpers import entry, item

import entries as E


class SanitizeTest(unittest.TestCase):
    def test_not_a_dict(self):
        for raw in (None, [], "text", 1):
            with self.subTest(raw=raw):
                self.assertIsNone(E.sanitize_summaries(raw))

    def test_keeps_only_known_string_fields(self):
        raw = {
            "overview": "  全体  ",
            "entries": {
                "CVE-1": {"title_ja": "t", "priority": "高", "extra": "x", "summary_ja": {"nested": 1},
                          "action_ja": "  "},
                "CVE-2": "not a dict",
                "CVE-3": {"unknown": "x"},
            },
            "groups": {"group-1": {"title_ja": "g", "affected_ja": "groups have no affected_ja"}},
        }
        self.assertEqual(E.sanitize_summaries(raw), {
            "overview": "全体",
            "entries": {"CVE-1": {"title_ja": "t", "priority": "高"}},
            "groups": {"group-1": {"title_ja": "g"}},
        })

    def test_wrong_table_types(self):
        self.assertEqual(E.sanitize_summaries({"entries": [], "groups": "x", "overview": 3}),
                         {"entries": {}, "groups": {}})


class ApplySummariesTest(unittest.TestCase):
    def test_fills_missing_fields_from_source(self):
        e = entry(item("JVNDB-1", "jvn", cves=["CVE-1"], severity="medium", products=["Acme App"]))
        missing = E.apply_summaries([e], {"entries": {"CVE-1": {"title_ja": "要約タイトル", "priority": "高"}}})
        self.assertEqual(missing, [])
        s = e["summary"]
        self.assertEqual(s["title_ja"], "要約タイトル")
        self.assertEqual(s["summary_ja"], "JVNDB-1 description")
        self.assertEqual(s["affected_ja"], "Acme App")
        self.assertEqual(s["priority"], "高")
        self.assertTrue(s["generated"])

    def test_invalid_priority_falls_back(self):
        e = entry(item("A", cves=["CVE-1"], severity="medium"))
        E.apply_summaries([e], {"entries": {"CVE-1": {"title_ja": "t", "priority": "とても高い"}}})
        self.assertEqual(e["summary"]["priority"], "中")

    def test_priority_is_not_lowered_below_floor(self):
        e = entry(item("A", cves=["CVE-1"], severity="low", kev=True))
        E.apply_summaries([e], {"entries": {"CVE-1": {"title_ja": "t", "priority": "低"}}})
        self.assertEqual(e["summary"]["priority"], "高")

    def test_missing_summary_uses_original_text(self):
        e = entry(item("A", cves=["CVE-1"]))
        self.assertEqual(E.apply_summaries([e], None), ["CVE-1"])
        self.assertFalse(e["summary"]["generated"])
        self.assertEqual(e["summary"]["title_ja"], "A title")

    def test_group_summaries(self):
        doc = {"entries": [], "groups": {
            "group-a": {"product": "Acme App", "kind": "product", "summary": None},
            "group-b": {"product": "Acme", "kind": "vendor", "summary": None},
            "group-c": {"product": "Done", "summary": {"title_ja": "済み"}},
        }}
        missing = E.apply_group_summaries(doc, {"groups": {"group-a": {"title_ja": "まとめ"}}})
        self.assertEqual(missing, ["group-b"])
        self.assertEqual(doc["groups"]["group-a"]["summary"]["title_ja"], "まとめ")
        self.assertEqual(doc["groups"]["group-b"]["summary"]["title_ja"], "Acmeの脆弱性")
        self.assertEqual(doc["groups"]["group-c"]["summary"], {"title_ja": "済み"})


class ReuseSummariesTest(unittest.TestCase):
    def doc(self, *entries, overview=None):
        return {"entries": list(entries), "groups": {}, "overview": overview}

    def test_reuses_generated_summary_with_same_sources(self):
        old = self.doc(entry(item("A", cves=["CVE-1"]), summary={"title_ja": "旧", "generated": True}),
                       overview="旧まとめ")
        new = self.doc(entry(item("A", cves=["CVE-1"])))
        self.assertEqual(E.reuse_summaries(new, [old]), (1, 0, True))
        self.assertEqual(new["entries"][0]["summary"]["title_ja"], "旧")
        self.assertEqual(new["overview"], "旧まとめ")

    def test_does_not_reuse_when_sources_changed(self):
        old = self.doc(entry(item("A", cves=["CVE-1"]), summary={"title_ja": "旧", "generated": True}))
        new = self.doc(entry(item("A", cves=["CVE-1"]), item("K", "kev", cves=["CVE-1"])))
        self.assertEqual(E.reuse_summaries(new, [old]), (0, 0, False))
        self.assertIsNone(new["entries"][0]["summary"])

    def test_does_not_reuse_fallback(self):
        old = self.doc(entry(item("A", cves=["CVE-1"]), summary={"title_ja": "原文", "generated": False}))
        new = self.doc(entry(item("A", cves=["CVE-1"])))
        self.assertEqual(E.reuse_summaries(new, [old])[0], 0)


class ClaudeInputTest(unittest.TestCase):
    def test_only_text_fields_are_passed(self):
        e = entry(item("A", cves=["CVE-1"], kev=True))
        (out,) = E.claude_input([e])
        self.assertEqual(set(out), {"key", "cves", "sources"})
        self.assertNotIn("previous", out["sources"][0])


if __name__ == "__main__":
    unittest.main()
