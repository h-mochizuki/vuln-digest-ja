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


if __name__ == "__main__":
    unittest.main()
