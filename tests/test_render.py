"""ページの作り方のうち、外部の文章をそのまま埋め込まないための処理。"""
import re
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


def followup(source, cve):
    f = item(cve, source)
    if source == "epss":
        f["extra"] = {"epss": {"cve": cve, "score": 0.2, "percentile": 0.9}, "level": 1,
                      "priority_from": "中", "priority_to": "高"}
    if source.startswith("ssvc"):  # ssvc:active / ssvc:poc
        f["source"], exploitation = source.split(":")
        f["extra"] = {"ssvc": {"cve": cve, "exploitation": exploitation, "date": "2026-12-09"},
                      "priority_from": "中", "priority_to": "緊急" if exploitation == "active" else "高"}
    return {"item": f, "original": {"date": "2026-12-01", "key": cve, "cve": cve}}


class CriticalWarningTest(unittest.TestCase):
    def md(self, updates=None, warned=False, severity="critical", **kw):
        src = item("CVE-1", severity=severity, **kw)
        if "ssvc" in src["extra"]:
            src["extra"]["ssvc"].update({"cve": "CVE-1"})
        e = entry(src, summary={"title_ja": "t", "summary_ja": "概要文", "affected_ja": "a", "action_ja": "a",
                                "priority": "高", **({"warned": True} if warned else {})})
        if updates:
            e["updates"] = [{"date": "2026-12-12", "cve": "CVE-1", "priority_from": "高", "priority_to": "緊急", **updates}]
        return "\n".join(R.render_entry(e))

    def test_line_follows_summary_and_depends_on_exploitation(self):
        for want, kw in (("悪用の情報がなくても", {}), ("悪用の情報がなくても", {"ssvc": "none"}),
                         ("PoC（実証コード）が公開されており", {"ssvc": "poc"}),
                         ("すでに悪用が確認", {"ssvc": "active"}), ("すでに悪用が確認", {"kev": True}),
                         ("すでに悪用が確認", {"updates": {"kind": "kev"}}),
                         ("PoC（実証コード）が公開されており", {"updates": {"kind": "ssvc", "ssvc": {"exploitation": "poc"}}})):
            with self.subTest(**kw):
                self.assertRegex(self.md(**kw), r"\*\*概要\*\*: 概要文\n- \*\*⚠️ CVSS 9.0 以上\*\*: .*" + want)

    def test_no_line_when_warned_or_not_critical(self):
        self.assertNotIn("⚠️", self.md(warned=True))
        self.assertNotIn("⚠️", self.md(severity="high"))


class ReportLayoutTest(unittest.TestCase):
    def report(self, **kw):
        def e(ident, **x):
            src = item(ident, **x)
            if "ssvc" in src["extra"]:
                src["extra"]["ssvc"].update({"cve": ident, "date": "2026-12-09"})
            return entry(src, summary={"title_ja": f"{ident} 題", "summary_ja": "要約", "affected_ja": "",
                                                    "action_ja": "", "priority": "高", "generated": True})
        doc = news_doc(topics=[])
        doc.update({"overview": "要点", "errors": ["jvn: timeout"],
                    "entries": [e("CVE-KEV", kev=True), e("CVE-ACTIVE", ssvc="active"), e("CVE-POC", ssvc="poc")],
                    "followups": [followup(s, f"CVE-F-{s}") for s in ("kev", "epss", "jvn")],
                    "overflow_entries": [entry(item("CVE-OVER"))],
                    "alerts": [{"source": "ipa", "title": "注意", "url": "https://ipa.example/", "date": "2026-12-10"}]})
        doc["news_topics"] = None
        doc.update(kw)
        return R.render_report(doc)

    def test_table_order_matches_sections(self):
        md = self.report()
        order = ["exploited", "alerts", "news", "list", "followups", "overflow"]
        table = md[md.index("| 区分 |"):md.index('<h2 id="exploited">')]
        self.assertEqual(re.findall(r"\]\(#([a-z]+)\)", table), order)
        self.assertEqual(re.findall(r'<h2 id="([a-z]+)">', md), order)
        self.assertLess(md.index("jvn: timeout"), md.index("## 今日のポイント"))
        self.assertLess(md.index("## 今日のポイント"), md.index("| 区分 |"))

    def test_exploited_includes_new_and_followups_without_repeating(self):
        md = self.report()
        box = md[md.index('<h2 id="exploited">'):md.index('<h2 id="alerts">')]
        for cve in ("CVE-KEV", "CVE-ACTIVE", "CVE-F-kev", "CVE-F-epss"):
            self.assertIn(cve, box)
        self.assertNotIn("CVE-POC", box)
        self.assertIn("（新規 2・以前に掲載 2） | 4 |", md)
        rest = md[md.index('<h2 id="followups">'):md.index('<h2 id="overflow">')]
        self.assertIn("CVE-F-jvn", rest)
        self.assertNotIn("CVE-F-kev", rest)
        self.assertNotIn("CVE-F-epss", rest)

    def test_ssvc_followups_are_in_exploited_section(self):
        md = self.report(followups=[followup("ssvc:active", "CVE-S-A"), followup("ssvc:poc", "CVE-S-P")])
        confirmed, likely = md[md.index('<h2 id="exploited">'):md.index('<h2 id="alerts">')].split("### 📈")
        self.assertIn("CVE-S-A", confirmed)
        self.assertIn("CISA SSVC（2026-12-09）", confirmed)
        self.assertIn("CVE-S-P", likely)
        self.assertIn("🟡 中 → 🟠 高", likely)
        self.assertNotIn("CVE-S-A", likely)
        self.assertNotIn('<h2 id="followups">', md)
        self.assertIn("| CISA SSVC（PoC 公開・悪用確認など） | - | 2 |", md)

    def test_updates_are_noted_in_original_entry(self):
        e = entry(item("CVE-1"), summary={"title_ja": "t", "summary_ja": "s", "affected_ja": "a", "action_ja": "a",
                                          "priority": "中"})
        e["updates"] = [
            {"date": "2026-12-12", "kind": "ssvc", "cve": "CVE-1", "ssvc": {"exploitation": "poc"},
             "priority_from": "中", "priority_to": "高"},
            {"date": "2026-12-14", "kind": "kev", "cve": "CVE-1", "priority_from": "高", "priority_to": "緊急"},
            {"date": "2026-12-15", "kind": "epss", "cve": "CVE-1", "score": 0.6, "percentile": 0.99, "level": 2,
             "priority_from": "緊急", "priority_to": "緊急"}]
        self.assertEqual(R.raised_note(e), " → 🔴 緊急（12/14）")
        md = "\n".join(R.render_entry(e))
        for text in ("PoC（実証コード）が公開されました", "CISA KEV に追加され", "EPSS が 60.0%", "🔴 緊急 のまま"):
            self.assertIn(text, md)

    def test_rule_note_only_when_rules_are_mixed(self):
        old = {"date": "2026-12-24", "ruled": False, "total": 1}
        new = {"date": "2026-12-25", "ruled": True, "total": 1}
        self.assertEqual(R.rule_note([old], ""), [])
        self.assertEqual(R.rule_note([new], ""), [])
        self.assertIn("2026-12-24 まで", R.rule_note([new, old], "../")[0])

    def test_empty_sections_are_omitted(self):
        md = self.report(entries=[], followups=[], alerts=[], overflow_entries=[])
        self.assertEqual(re.findall(r'<h2 id="([a-z]+)">', md), ["news"])
        self.assertEqual(re.findall(r"\]\(#([a-z]+)\)", md[md.index("| 区分 |"):md.index("<h2")]), ["news"])

    def test_fixed_note_when_there_is_no_cve(self):
        md = self.report(overview=None, entries=[], followups=[], alerts=[], overflow_entries=[])
        self.assertIn("## 今日のポイント\n\n新規の脆弱性（CVE）はありません。インシデント・ニュースはあるので", md)
        md = self.report(overview=None, entries=[])  # 上限を超えた項目がある日は「ない」と書かない
        self.assertNotIn("新規の脆弱性（CVE）はありません", md)


if __name__ == "__main__":
    unittest.main()
