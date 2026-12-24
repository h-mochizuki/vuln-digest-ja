"""情報源のデータを項目の形に変える処理（通信はしない）。"""
import io
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock
import xml.etree.ElementTree as ET

import helpers  # noqa: F401  scripts/ を import できるようにする

import collect as C

JVN_RDF = """<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns="http://purl.org/rss/1.0/" xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns:dcterms="http://purl.org/dc/terms/" xmlns:sec="http://jvn.jp/rss/mod_sec/">
  <item>
    <title>Acme App におけるコマンドインジェクションの脆弱性</title>
    <link>https://jvndb.jvn.jp/ja/contents/2026/JVNDB-2026-012345.html</link>
    <description>&lt;p&gt;Acme App には   脆弱性が存在します。&lt;/p&gt;</description>
    <sec:identifier>JVNDB-2026-012345</sec:identifier>
    <sec:cpe vendor="Acme" product="App">cpe:/a:acme:app</sec:cpe>
    <sec:cpe vendor="Acme" product="App Server">cpe:/a:acme:app_server</sec:cpe>
    <sec:cvss score="7.5" severity="High" vector="AV:N/AC:L/Au:N/C:P/I:P/A:P" version="2.0"/>
    <sec:cvss score="9.8" severity="Critical" vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" version="3.0"/>
    <sec:references source="CVE" id="CVE-2026-1111">https://www.cve.org/CVERecord?id=CVE-2026-1111</sec:references>
    <sec:references source="JVN" id="JVN#1">https://jvn.jp/</sec:references>
    <dcterms:issued>2026-12-10T10:15+09:00</dcterms:issued>
  </item>
  <item>
    <title>低い CVSS</title>
    <sec:identifier>JVNDB-2026-012346</sec:identifier>
    <sec:cvss score="5.0" version="3.0"/>
  </item>
  <item>
    <title>JPCERT/CC 調整分</title>
    <sec:identifier>JVNDB-2026-000123</sec:identifier>
    <sec:cvss score="4.3" version="3.0"/>
  </item>
</rdf:RDF>"""

JVN_CFG = {"min_cvss": 7.0, "include_unscored": False, "always_include_jpcert": True}


class JvnTest(unittest.TestCase):
    def items(self):
        root = ET.fromstring(JVN_RDF)
        out = {}
        for it in root.findall("rss:item", C.NS):
            ident = it.findtext("sec:identifier", namespaces=C.NS)
            issued = C.parse_dt(it.findtext("dcterms:issued", namespaces=C.NS))
            out[ident] = C.jvn_item(it, JVN_CFG, ident, issued)
        return out

    def test_item(self):
        it = self.items()["JVNDB-2026-012345"]
        self.assertEqual(it["cvss"], 9.8)  # 新しい CVSS の版を使う
        self.assertEqual(it["severity"], "critical")
        self.assertEqual(it["cves"], ["CVE-2026-1111"])
        self.assertEqual(it["products"], ["Acme App", "Acme App Server"])
        self.assertEqual(it["extra"]["vendors"], ["Acme"])
        self.assertEqual(it["description"], "Acme App には 脆弱性が存在します。")
        self.assertEqual(it["published"], "2026-12-10T10:15:00+09:00")
        self.assertFalse(it["extra"]["jpcert"])

    def test_filters_by_cvss_but_keeps_jpcert(self):
        items = self.items()
        self.assertIsNone(items["JVNDB-2026-012346"])
        self.assertTrue(items["JVNDB-2026-000123"]["extra"]["jpcert"])


class JvnGapTest(unittest.TestCase):
    """新着 RSS（約500件）から、対象日の分が押し出されていないか。"""

    def issued(self, *values):
        return [C.parse_dt(v) for v in values]

    def test_feed_reaching_before_target_day_is_ok(self):
        self.assertIsNone(C.jvn_gap(self.issued("2026-12-11T10:00+09:00", "2026-12-09T23:59+09:00"), "2026-12-10"))
        self.assertIsNone(C.jvn_gap(self.issued("2026-12-10T00:00+09:00"), "2026-12-10"))
        self.assertIsNone(C.jvn_gap([], "2026-12-10"))

    def test_feed_starting_in_the_middle_of_target_day(self):
        gap = C.jvn_gap(self.issued("2026-12-11T10:00+09:00", "2026-12-10T12:38+09:00"), "2026-12-10")
        self.assertIn("2026-12-10 12:38 より前", gap)

    def test_compares_in_japan_time(self):
        # 12/9 15:30 UTC は、日本時間では 12/10 0:30
        self.assertIsNotNone(C.jvn_gap(self.issued("2026-12-09T15:30:00Z"), "2026-12-10"))

    def test_collect_jvn_reports_gap_and_keeps_items(self):
        for date, n in (("2026-12-10", 1), ("2026-12-11", 0)):  # RSS は 12/10 10:15 の分から
            errors = []
            with mock.patch.object(C, "http_get", return_value=(JVN_RDF.encode(), {})), \
                    redirect_stderr(io.StringIO()):
                items = C.collect_jvn({**JVN_CFG, "url": "x"}, C.Scope(date, 0, set()), errors)
            self.assertEqual((len(items), len(errors)), (n, n))


class JvnBackfillTest(unittest.TestCase):
    """欠けた日の項目を、年ごとの RSS から拾う。"""
    CFG = {**JVN_CFG, "year_url": "https://jvn.example/{year}"}
    MODIFIED = "Sun, 13 Dec 2026 00:02:25 GMT"

    def run_backfill(self, gaps, known=(), have=(), read=None):
        requests = {}

        def get(url, headers):
            requests[url[-4:]] = headers["If-Modified-Since"]
            if url.endswith("2025"):
                raise urllib.error.HTTPError(url, 304, "Not Modified", {}, None)
            return JVN_RDF.encode(), {"Last-Modified": self.MODIFIED}
        with mock.patch.object(C, "http_get", side_effect=get), redirect_stdout(io.StringIO()):
            items, feeds = C.backfill_jvn(self.CFG, C.Scope("2026-12-13", 7, set(known)), gaps, read or {}, set(have))
        return [i["id"] for i in items], feeds, requests

    def test_picks_only_items_of_gap_days(self):
        ids, feeds, requests = self.run_backfill(["2026-12-10"])
        self.assertEqual(ids, ["JVNDB-2026-012345"])
        self.assertEqual(feeds, {"2026": self.MODIFIED})  # 304 の年は記録しない
        self.assertEqual(requests, {y: "Wed, 09 Dec 2026 15:00:00 GMT" for y in ("2025", "2026")})  # 欠けた日の初め
        self.assertEqual(self.run_backfill(["2026-12-11"])[0], [])

    def test_skips_items_already_listed_or_collected(self):
        self.assertEqual(self.run_backfill(["2026-12-10"], known=["JVNDB-2026-012345"])[0], [])
        self.assertEqual(self.run_backfill(["2026-12-10"], have=["JVNDB-2026-012345"])[0], [])

    def test_asks_only_for_changes_since_last_read(self):
        requests = self.run_backfill(["2026-12-10"], read={"2026": self.MODIFIED})[2]
        self.assertEqual(requests["2026"], self.MODIFIED)

    def test_state_comes_from_earlier_days_in_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            for d, extra in (("2026-12-05", {"jvn_gap": True}), ("2026-12-07", {"jvn_gap": True}),
                             ("2026-12-08", {"jvn_year_feeds": {"2026": "old"}}),
                             ("2026-12-09", {"jvn_year_feeds": {"2026": "new"}}),
                             ("2026-12-13", {"jvn_gap": True, "jvn_year_feeds": {"2026": "self"}})):
                helpers.write_day(Path(tmp), {"date": d, **extra})
            # 期間（7日）より前の日と、対象日そのものは見ない（同じ日を実行し直しても同じ結果になる）
            self.assertEqual(C.jvn_backfill_state(Path(tmp), C.Scope("2026-12-13", 7, set())),
                             (["2026-12-07"], {"2026": "new"}))


class KevTest(unittest.TestCase):
    def test_item(self):
        v = {"cveID": "CVE-2026-1", "vendorProject": "Acme", "product": "Gateway",
             "vulnerabilityName": "Acme Gateway RCE", "shortDescription": "desc", "dateAdded": "2026-12-10",
             "dueDate": "2026-12-31", "requiredAction": "Apply updates.", "knownRansomwareCampaignUse": "Known",
             "notes": "https://acme.example/advisory; https://nvd.nist.gov/vuln/detail/CVE-2026-1"}
        it = C.kev_item(v)
        self.assertEqual(it["products"], ["Acme Gateway"])
        self.assertEqual(it["extra"]["references"], ["https://acme.example/advisory"])  # NVD は除く
        self.assertEqual(it["extra"]["vendors"], ["Acme"])


class GhsaTest(unittest.TestCase):
    def test_item(self):
        a = {"ghsa_id": "GHSA-xxxx", "cve_id": "CVE-2026-2", "summary": "Prototype pollution",
             "description": "d", "severity": "high", "published_at": "2026-12-10T01:00:00Z",
             "html_url": "https://github.com/advisories/GHSA-xxxx",
             "cvss_severities": {"cvss_v3": {"score": 8.1, "vector_string": "CVSS:3.1/AV:N"}},
             "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "lib"},
                                  "vulnerable_version_range": "< 1.2.3", "first_patched_version": "1.2.3"}],
             "cwes": [{"cwe_id": "CWE-1321"}]}
        it = C.ghsa_item(a)
        self.assertEqual(it["cvss"], 8.1)
        self.assertEqual(it["products"], ["npm:lib"])
        self.assertEqual(it["extra"]["packages"][0]["patched"], "1.2.3")
        self.assertEqual(it["extra"]["cwes"], ["CWE-1321"])

    def test_cvss_v4_vector_only(self):
        self.assertEqual(C.ghsa_cvss({"cvss_severities": {"cvss_v4": {"vector_string": "CVSS:4.0/AV:N"}}}),
                         (None, "CVSS:4.0/AV:N"))


class HelpersTest(unittest.TestCase):
    def test_severity_from_score(self):
        self.assertEqual([C.severity_from_score(s) for s in (None, 0, 3.9, 4.0, 7.0, 9.0)],
                         [None, None, "low", "medium", "high", "critical"])

    def test_parse_dt_and_jst_date(self):
        self.assertEqual(C.jst_date(C.parse_dt("2026-12-09T16:00:00Z")), "2026-12-10")
        self.assertEqual(C.jst_date(C.parse_dt("2026-12-09T14:59:59Z")), "2026-12-09")
        self.assertIsNone(C.parse_dt("not a date"))

    def test_trim(self):
        self.assertEqual(C.trim("<b>a</b>\n\n b &amp; c"), "a b & c")
        long = "x" * (C.CONFIG["description_max_chars"] + 10)
        self.assertTrue(C.trim(long).endswith("…"))

    def test_alert_title(self):
        self.assertEqual(C.alert_title("jpcert", "注意喚起: Acme の脆弱性（更新）"), ("Acme の脆弱性", True))
        self.assertEqual(C.alert_title("jpcert", "注意喚起：Acme の脆弱性 (公開)"), ("Acme の脆弱性", False))
        self.assertEqual(C.alert_title("ipa", "更新：Acme の脆弱性"), ("Acme の脆弱性", True))

    def test_scope(self):
        scope = C.Scope("2026-12-10", 7, known={"OLD"})
        self.assertTrue(scope("A", "2026-12-10"))
        self.assertTrue(scope("B", "2026-12-03"))
        self.assertFalse(scope("C", "2026-12-02"))
        self.assertFalse(scope("D", "2026-12-11"))
        self.assertFalse(scope("OLD", "2026-12-10"))
        self.assertEqual(scope.late_ids, {"B"})


if __name__ == "__main__":
    unittest.main()


NEWS_RDF = """<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns="http://purl.org/rss/1.0/" xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns:dc="http://purl.org/dc/elements/1.1/">
  <item>
    <title>Acme 社に不正アクセス  顧客情報が流出</title>
    <link>https://news.example.jp/a1</link>
    <description>&lt;p&gt;Acme 社は   不正アクセスを公表した。&lt;/p&gt;</description>
    <dc:date>2026-12-10T09:00:00+09:00</dc:date>
  </item>
  <item>
    <title>前日の記事</title>
    <link>https://news.example.jp/a0</link>
    <dc:date>2026-12-09T23:59:00+09:00</dc:date>
  </item>
  <item>
    <title>リンクなし</title>
    <dc:date>2026-12-10T10:00:00+09:00</dc:date>
  </item>
</rdf:RDF>"""

NEWS_RSS2 = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item>
    <title>Acme breach exposes customer data</title>
    <link>https://en.example.com/b1</link>
    <description><![CDATA[Acme disclosed a breach.]]></description>
    <pubDate>Wed, 09 Dec 2026 20:00:00 -0500</pubDate>
  </item>
  <item>
    <title>Same URL as the Japanese feed</title>
    <link>https://news.example.jp/a1</link>
    <pubDate>Thu, 10 Dec 2026 01:00:00 +0000</pubDate>
  </item>
  <item>
    <title>Bad date</title>
    <link>https://en.example.com/b2</link>
    <pubDate>someday</pubDate>
  </item>
</channel></rss>"""


class NewsTest(unittest.TestCase):
    def test_parse_feed_rdf_and_rss2(self):
        rdf = C.parse_feed(NEWS_RDF.encode())
        self.assertEqual([r["link"] for r in rdf], ["https://news.example.jp/a1", "https://news.example.jp/a0", ""])
        self.assertEqual(rdf[0]["dt"].isoformat(), "2026-12-10T09:00:00+09:00")
        rss = C.parse_feed(NEWS_RSS2.encode())
        self.assertEqual(rss[0]["title"], "Acme breach exposes customer data")
        self.assertEqual(C.jst_date(rss[0]["dt"]), "2026-12-10")  # 米国東部 9日 20時 = 日本時間 10日 10時
        self.assertIsNone(rss[2]["dt"])

    def test_news_article(self):
        a = C.news_article("jp", "JP News", C.parse_feed(NEWS_RDF.encode())[0], 10)
        self.assertEqual(a["id"], "https://news.example.jp/a1")
        self.assertEqual(a["title"], "Acme 社に不正アクセス 顧客情報が流出")
        self.assertEqual(a["source_name"], "JP News")
        self.assertEqual(a["date"], "2026-12-10")
        self.assertEqual(a["excerpt"], "Acme 社は 不正…")  # HTML を外し、指定の文字数で切る
        raws = C.parse_feed(NEWS_RDF.encode()) + C.parse_feed(NEWS_RSS2.encode())
        self.assertIsNone(C.news_article("jp", "JP", raws[2], 10))  # リンクなし
        self.assertIsNone(C.news_article("en", "EN", raws[5], 10))  # 日付が読めない
        self.assertIsNone(C.news_article("x", "X", {**raws[0], "link": "javascript:alert(1)"}, 10))

    def test_pick_news_alternates_sources(self):
        arts = [{"id": f"{s}{i}", "source": s, "published": f"2026-12-10T0{i}:00:00+09:00"}
                for s in ("a", "b") for i in range(1, 5)] + [{"id": "c1", "source": "c",
                                                              "published": "2026-12-10T00:30:00+09:00"}]
        picked = C.pick_news(arts, 5)
        self.assertEqual(sorted(p["id"] for p in picked), ["a3", "a4", "b3", "b4", "c1"])
        self.assertEqual(picked[0]["published"], "2026-12-10T04:00:00+09:00")  # 新しい順
        self.assertEqual(len(C.pick_news(arts, 100)), 9)

    def test_collect_news(self):
        feeds = {"https://jp/rss": NEWS_RDF, "https://en/rss": NEWS_RSS2}

        def fake_get(url, headers=None):
            if url not in feeds:
                raise OSError("down")
            return feeds[url].encode(), {}

        cfg = {"max_per_day": 40, "excerpt_max_chars": 300, "feeds": {
            "jp": {"name": "JP", "url": "https://jp/rss"},
            "en": {"name": "EN", "url": "https://en/rss"},
            "off": {"name": "OFF", "url": "https://off/rss", "enabled": False},
            "down": {"name": "DOWN", "url": "https://down/rss"},
        }}
        with mock.patch.object(C, "http_get", fake_get), mock.patch("sys.stderr"), mock.patch("sys.stdout"):
            news, errors = C.collect_news(cfg, lambda ident, d: d == "2026-12-10" and ident != "https://en.example.com/b9")
        # 前日の記事は拾わない。同じ URL は設定で先の情報源（jp）を使う
        self.assertEqual({(n["source"], n["id"]) for n in news},
                         {("jp", "https://news.example.jp/a1"), ("en", "https://en.example.com/b1")})
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith("down: OSError"))

        cfg["max_per_day"] = 1
        with mock.patch.object(C, "http_get", fake_get), mock.patch("sys.stderr"), mock.patch("sys.stdout"):
            news, _ = C.collect_news(cfg, lambda ident, d: True)
        self.assertEqual(sorted(n["date"] for n in news), ["2026-12-09", "2026-12-10"])  # 日付ごとに上限
