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
            "entries": {"CVE-1": {"title_ja": "t"}},  # 優先度は受け取らない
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
        self.assertEqual(s["priority"], "低")
        self.assertTrue(s["generated"])

    def test_priority_is_decided_by_script(self):
        for prio in ("低", "高", "とても高い"):
            e = entry(item("A", cves=["CVE-1"], severity="low", kev=True))
            E.apply_summaries([e], {"entries": {"CVE-1": {"title_ja": "t", "priority": prio}}})
            self.assertEqual(e["summary"]["priority"], "緊急")

    def test_warned_only_when_critical_summary_is_written(self):
        full, partial = {"title_ja": "t", "summary_ja": "s"}, {"title_ja": "t"}
        for severity, written, want in (("critical", full, True), ("high", full, False),
                                        ("critical", partial, False), ("critical", None, False)):
            with self.subTest(severity=severity, written=written):
                e = entry(item("A", cves=["CVE-1"], severity=severity))
                E.apply_summaries([e], {"entries": {"CVE-1": written} if written else {}})
                self.assertEqual(e["summary"].get("warned", False), want)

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


class RepeatedSentenceTest(unittest.TestCase):
    def test_drops_only_consecutive_duplicates(self):
        for text, want in (("A。B。B。", "A。B。"), ("A。B。A。", "A。B。A。"), ("末尾に句点なし", "末尾に句点なし"), ("", "")):
            with self.subTest(text=text):
                self.assertEqual(E.drop_repeated_sentences(text), want)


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
        self.assertEqual(set(out), {"key", "cves", "priority", "critical", "sources"})
        self.assertEqual((out["priority"], out["critical"]), ("緊急", False))
        self.assertNotIn("previous", out["sources"][0])

    def test_critical_flag(self):
        for cvss, severity, want in ((9.0, "critical", True), (None, "critical", True), (8.9, "high", False)):
            it = item("A", severity=severity)
            it["cvss"] = cvss
            self.assertEqual(E.claude_input([entry(it)])[0]["critical"], want)


def news_doc(*urls, topics=None):
    doc = {"date": "2026-12-10", "entries": [], "groups": {},
           "news": [{"id": u, "source": "jp", "source_name": "JP", "official": False, "title": f"見出し {u}",
                     "url": u, "published": "2026-12-10T09:00:00+09:00", "date": "2026-12-10"} for u in urls]}
    if topics is not None:
        doc["news_topics"] = topics
    return doc


class NewsSummaryTest(unittest.TestCase):
    def test_sanitize_news(self):
        out = E.sanitize_summaries({"news": [
            {"title_ja": " 見出し ", "summary_ja": "要約", "priority": "高", "items": ["news-a", 1, " "], "url": "https://evil"},
            {"title_ja": "記事なし", "summary_ja": "x", "items": []},
            "文字列",
        ]})
        self.assertEqual(out["news"], [{"title_ja": "見出し", "summary_ja": "要約", "priority": "高", "items": ["news-a"]}])
        self.assertNotIn("news", E.sanitize_summaries({"entries": {}}))  # ないときは「要約なし」と区別する
        self.assertEqual(E.sanitize_summaries({"news": []})["news"], [])  # 載せるものがない
        many = [{"title_ja": "t", "summary_ja": "s", "items": ["k"]}] * (E.MAX_NEWS_TOPICS + 5)
        self.assertEqual(len(E.sanitize_summaries({"news": many})["news"]), E.MAX_NEWS_TOPICS)

    def test_apply_news_topics(self):
        doc = news_doc("https://n/1", "https://n/2", "https://n/3")
        k1, k2, k3 = (E.news_key(a) for a in doc["news"])
        ok = E.apply_news_topics(doc, {"news": [
            {"title_ja": "A", "summary_ja": "a", "priority": "最優先", "items": [k1, k2, k1, "news-unknown"]},
            {"title_ja": "B", "summary_ja": "b", "priority": "低", "items": [k2]},  # k2 は先の話題で使った
            {"title_ja": "C", "summary_ja": "c", "items": ["news-unknown"]},
        ]})
        self.assertTrue(ok)
        self.assertEqual(len(doc["news_topics"]), 1)
        t = doc["news_topics"][0]
        self.assertEqual((t["key"], t["items"], t["priority"]), (k1, [k1, k2], "中"))  # 不正な優先度は「中」
        self.assertFalse(E.news_pending(doc))

    def test_apply_without_news_keeps_pending(self):
        doc = news_doc("https://n/1")
        self.assertTrue(E.news_pending(doc))
        self.assertFalse(E.apply_news_topics(doc, {"entries": {}}))
        self.assertFalse(E.apply_news_topics(doc, None))
        self.assertTrue(E.news_pending(doc))
        self.assertFalse(E.news_pending(news_doc()))  # 記事がなければ要約しない

    def test_reuse_news_only_when_same_articles(self):
        topics = [{"key": "x", "title_ja": "A", "summary_ja": "a", "priority": "高", "items": ["x"]}]
        old = news_doc("https://n/1", "https://n/2", topics=topics)
        doc = news_doc("https://n/2", "https://n/1")
        self.assertTrue(E.reuse_news(doc, [old]))
        self.assertEqual(doc["news_topics"], topics)
        doc = news_doc("https://n/1", "https://n/3")
        self.assertFalse(E.reuse_news(doc, [old]))
        self.assertTrue(E.news_pending(doc))

    def test_claude_news_input_takes_excerpt_from_collected(self):
        doc = news_doc("https://n/1")
        got = E.claude_news_input(doc, [{"id": "https://n/1", "excerpt": "抜粋"}])
        self.assertEqual(got, [{"key": E.news_key(doc["news"][0]), "source_name": "JP", "official": False,
                                "title": "見出し https://n/1", "excerpt": "抜粋", "published": "2026-12-10T09:00:00+09:00"}])


if __name__ == "__main__":
    unittest.main()
