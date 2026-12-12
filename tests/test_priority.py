"""優先度の判定（深刻度・KEV・国内の注意喚起・SSVC・EPSS）。vuln-check-local も同じ判定に合わせている。"""
import unittest

from helpers import LEVEL1, LEVEL2, entry, item

import entries as E


class DefaultPriorityTest(unittest.TestCase):
    def test_severity(self):
        self.assertEqual(E.default_priority(item("A", severity="critical")), "緊急")
        self.assertEqual(E.default_priority(item("A", severity="high")), "高")
        self.assertEqual(E.default_priority(item("A", severity="medium")), "中")
        self.assertEqual(E.default_priority(item("A", severity="low")), "低")
        self.assertEqual(E.default_priority(item("A", severity=None)), "低")

    def test_exploited_or_alerted_is_at_least_high(self):
        for kw in ({"kev": True}, {"alert": True}, {"ssvc": "active"}):
            with self.subTest(**kw):
                self.assertEqual(E.default_priority(item("A", severity="medium", **kw)), "高")
                self.assertEqual(E.default_priority(item("A", severity="critical", **kw)), "緊急")

    def test_poc_alone_does_not_raise(self):
        self.assertEqual(E.default_priority(item("A", severity="medium", ssvc="poc")), "中")

    def test_epss_levels(self):
        self.assertEqual(E.default_priority(item("A", severity="low", epss=LEVEL1["min"] - 0.001)), "低")
        self.assertEqual(E.default_priority(item("A", severity="low", epss=LEVEL1["min"])), LEVEL1["priority"])
        self.assertEqual(E.default_priority(item("A", severity="low", epss=LEVEL2["min"])), LEVEL2["priority"])

    def test_entry_takes_highest_source(self):
        e = entry(item("JVNDB-1", "jvn", cves=["CVE-1"], severity="medium"),
                  item("GHSA-1", cves=["CVE-1"], severity="critical"))
        self.assertEqual(E.entry_default_priority(e), "緊急")


class EnforcePriorityTest(unittest.TestCase):
    def test_raises_summary_priority_to_floor(self):
        e = entry(item("A", severity="low", kev=True), summary={"priority": "低"})
        E.enforce_priority(e)
        self.assertEqual(e["summary"]["priority"], "高")

    def test_keeps_higher_summary_priority(self):
        e = entry(item("A", severity="low", kev=True), summary={"priority": "緊急"})
        E.enforce_priority(e)
        self.assertEqual(e["summary"]["priority"], "緊急")

    def test_ignores_unknown_priority(self):
        e = entry(item("A", kev=True), summary={"priority": "???"})
        E.enforce_priority(e)
        self.assertEqual(e["summary"]["priority"], "???")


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
