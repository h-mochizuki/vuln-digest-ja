"""優先度の判定（深刻度・KEV・国内の注意喚起・SSVC・EPSS・攻撃条件）。vuln-check-local はこの結果をそのまま使う。"""
import unittest

from helpers import LEVEL1, LEVEL2, entry, item

import entries as E


REMOTE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
AUTH = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
CLICK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"


def mass(automatable="yes", impact="total"):
    return {"exploitation": "none", "automatable": automatable, "technical_impact": impact}


class RateTest(unittest.TestCase):
    def rate(self, cvss=None, **kw):
        ssvc = kw.pop("ssvc_full", None)
        it = item("A", **kw)
        it["cvss"] = cvss
        if ssvc:
            it["extra"]["ssvc"] = ssvc
        return E.default_priority(it)

    def test_severity_alone_is_at_most_medium(self):
        for want, kw in (("中", {"severity": "critical"}), ("中", {"severity": "high"}), ("中", {"severity": None, "cvss": 7.0}),
                         ("低", {"severity": "medium", "cvss": 6.9}), ("低", {"severity": "low"}), ("低", {"severity": None})):
            with self.subTest(**kw):
                self.assertEqual(self.rate(**kw), want)

    def test_exploited_is_urgent(self):
        for kw in ({"kev": True}, {"ssvc": "active"}, {"source": "kev"}):
            with self.subTest(**kw):
                self.assertEqual(self.rate(severity="low", **kw), "緊急")

    def test_alert_and_poc_are_high(self):
        for kw in ({"alert": True}, {"ssvc": "poc"}):
            with self.subTest(**kw):
                self.assertEqual(self.rate(severity="low", **kw), "高")
                self.assertEqual(self.rate(severity="critical", cvss=9.8, cvss_vector=REMOTE, **kw), "高")

    def test_remote_unauthenticated(self):
        for want, kw in (("高", {"cvss": 9.0, "cvss_vector": REMOTE}),
                         ("高", {"severity": "critical", "cvss_vector": REMOTE}),       # スコアがなくても critical
                         ("中", {"cvss": 8.9, "cvss_vector": REMOTE}),
                         ("中", {"cvss": 9.9, "cvss_vector": AUTH}),
                         ("中", {"cvss": 9.6, "cvss_vector": CLICK}),
                         ("高", {"cvss": 7.5, "cvss_vector": REMOTE, "ssvc_full": mass()}),
                         ("中", {"cvss": 7.5, "cvss_vector": REMOTE, "ssvc_full": mass(impact="partial")}),
                         ("中", {"cvss": 7.5, "cvss_vector": REMOTE, "ssvc_full": mass(automatable="no")}),
                         ("中", {"cvss": 8.8, "cvss_vector": AUTH, "ssvc_full": mass()})):
            with self.subTest(**kw):
                self.assertEqual(self.rate(**kw), want)

    def test_epss_levels(self):
        self.assertEqual(self.rate(severity="low", epss=LEVEL1["min"] - 0.001), "低")
        self.assertEqual(self.rate(severity="low", epss=LEVEL1["min"]), LEVEL1["priority"])
        self.assertEqual(self.rate(severity="low", epss=LEVEL2["min"]), LEVEL2["priority"])

    def test_entry_combines_sources(self):
        """CVSS ベクタと SSVC が別の情報源にあっても、合わせて判定する。"""
        a = item("JVNDB-1", "jvn", cves=["CVE-1"], cvss_vector=REMOTE)
        b = item("GHSA-1", cves=["CVE-1"])
        b["extra"]["ssvc"] = mass()
        self.assertEqual((E.default_priority(a), E.default_priority(b)), ("中", "中"))
        self.assertEqual(E.entry_default_priority(entry(a, b)), "高")

    def test_set_priority_overwrites_summary(self):
        for before in ("緊急", "低", "???"):
            e = entry(item("A", ssvc="poc"), summary={"priority": before})
            E.set_priority(e)
            self.assertEqual(e["summary"]["priority"], "高")


class LegacyRuleTest(unittest.TestCase):
    """基準を変える前の日（priority_rule がない）は、優先度を変えない。"""

    def doc(self, **kw):
        return {"version": E.VERSION, "date": "2026-12-01", "entries": [], "followups": [], "overflow_entries": [], **kw}

    def test_overflow_and_followups_keep_old_rule(self):
        over = [entry(item("C", severity="critical")), entry(item("H", severity="high")),
                entry(item("K", severity="medium", kev=True)), entry(item("P", severity="medium", ssvc="poc"))]
        old = E.finalize_doc(self.doc(overflow_entries=over, followups=[
            {"item": item("F", severity="high"), "original": {"date": "2026-11-01", "key": "F", "cve": "F"}}]))
        self.assertEqual([i["priority"] for i in old["overflow_items"]], ["緊急", "高", "高", "中"])
        self.assertEqual(old["items"][0]["priority"], "高")
        new = E.finalize_doc(self.doc(overflow_entries=over, priority_rule=E.PRIORITY_RULE))
        self.assertEqual([i["priority"] for i in new["overflow_items"]], ["中", "中", "緊急", "高"])

    def test_new_doc_has_rule(self):
        self.assertEqual(E.empty_doc("2026-12-26")["priority_rule"], E.PRIORITY_RULE)


class MustSummarizeTest(unittest.TestCase):
    def test_cases(self):
        cases = {
            "plain high": (item("A"), False),
            "critical": (item("A", severity="critical"), True),
            "kev": (item("A", severity="low", kev=True), True),
            "alert": (item("A", severity="low", alert=True), True),
            "ssvc active": (item("A", severity="low", ssvc="active"), True),
            "ssvc poc": (item("A", severity="low", ssvc="poc"), True),
            "ssvc none": (item("A", severity="low", ssvc="none"), False),
            "epss level1": (item("A", severity="low", epss=LEVEL1["min"]), True),
        }
        cases["mass exploitable"] = (item("A", cvss_vector=REMOTE), True)
        cases["mass exploitable"][0]["extra"]["ssvc"] = mass()
        for name, (it, want) in cases.items():
            with self.subTest(name):
                self.assertEqual(E.must_summarize(entry(it)), want)


class AttackConditionsTest(unittest.TestCase):
    def test_remote_unauthenticated(self):
        e = entry(item("A", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        ac = E.attack_conditions(e)
        self.assertTrue(ac["remote_unauth"])
        self.assertEqual(ac["labels"], ["ネットワーク経由", "認証不要", "ユーザー操作不要"])

    def test_needs_privileges(self):
        e = entry(item("A", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"))
        self.assertFalse(E.attack_conditions(e)["remote_unauth"])

    def test_no_vector(self):
        self.assertIsNone(E.attack_conditions(entry(item("A"))))


if __name__ == "__main__":
    unittest.main()
