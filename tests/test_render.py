"""ページの作り方のうち、外部の文章をそのまま埋め込まないための処理。"""
import unittest

from helpers import entry, item

import render as R


class EscapeTest(unittest.TestCase):
    def test_html_liquid_and_table(self):
        self.assertEqual(R.esc("<script>a|b</script> {{ site }}\n{% x %}"),
                         "&lt;script&gt;a&#124;b&lt;/script&gt; &#123;&#123; site &#125;&#125; &#123;% x %&#125;")

    def test_none(self):
        self.assertEqual(R.esc(None), "")


class RenderEntryTest(unittest.TestCase):
    def test_summary_text_is_escaped(self):
        e = entry(item("GHSA-1", cves=["CVE-1"]), summary={
            "title_ja": "<img src=x onerror=alert(1)>", "summary_ja": "{{ site.github }}",
            "affected_ja": "a|b", "action_ja": "更新", "priority": "高", "generated": True})
        md = "\n".join(R.render_entry(e))
        self.assertNotIn("<img", md)
        self.assertNotIn("{{", md)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", md)


def news_doc(topics=None):
    arts = [{"id": f"https://n.example/{i}", "source": "jp", "source_name": "JP<b>", "official": i == 2,
             "title": f"見出し{i} {{{{ site }}}}", "url": f"https://n.example/{i}",
             "published": f"2026-12-10T0{i}:00:00+09:00", "date": "2026-12-10"} for i in (1, 2, 3)]
    doc = {"date": "2026-12-10", "entries": [], "followups": [], "overflow_entries": [], "groups": {}, "news": arts}
    if topics is not None:
        doc["news_topics"] = topics
    return doc


class RenderNewsTest(unittest.TestCase):
    def test_topics_and_rest(self):
        doc = news_doc()
        k1, k2, _ = (R.E.news_key(a) for a in doc["news"])
        doc["news_topics"] = [{"key": k1, "title_ja": "<img src=x>", "summary_ja": "要約|x", "impact_ja": "影響",
                               "priority": "高", "items": [k1, k2]}]
        md = "\n".join(R.render_news(doc))
        self.assertIn('<h2 id="news">', md)
        self.assertIn(f'<a id="{k1}"></a>**&lt;img src=x&gt;**<br>要約&#124;x<br>影響: 影響', md)
        self.assertIn("[JP&lt;b&gt;](https://n.example/1)（報道）<br>[JP&lt;b&gt;](https://n.example/2)（公式）", md)
        self.assertIn("要約に含めなかった記事（1件）", md)
        self.assertIn('<a href="https://n.example/3">見出し3 &#123;&#123; site &#125;&#125;</a>', md)
        self.assertNotIn("{{", md)
        self.assertEqual(R.news_count(doc), 1)

    def test_fallback_without_summary(self):
        doc = news_doc()
        md = "\n".join(R.render_news(doc))
        self.assertIn("見出しをそのまま載せています", md)
        self.assertIn("[見出し3 &#123;&#123; site &#125;&#125;](https://n.example/3)", md)
        self.assertEqual(R.news_count(doc), 3)

    def test_news_only_day_has_report(self):
        doc = news_doc(topics=[])
        self.assertTrue(R.doc_has_content(doc))
        report = R.render_report(doc)
        self.assertIn("要約に含めなかった記事（3件）", report)
        self.assertEqual(R.render_news({"news": []}), [])

    def test_search_record(self):
        doc = news_doc()
        arts = {R.E.news_key(a): a for a in doc["news"]}
        k = next(iter(arts))
        rec = R.news_search_record("2026-12-10", {"key": k, "title_ja": "T", "summary_ja": "S", "impact_ja": "",
                                                  "priority": "高", "items": [k]}, arts)
        self.assertEqual((rec["k"], rec["c"], rec["p"], rec["s"], rec["n"]), (k, [], "高", ["news"], 1))
        self.assertIn("見出し1", rec["x"])


if __name__ == "__main__":
    unittest.main()
