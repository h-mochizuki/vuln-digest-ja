#!/usr/bin/env python3
"""work/day_draft.json（prepare.py）と work/summaries.json（Claude）から、GitHub Pages 用の Markdown を作る。

出力:
  data/YYYY-MM-DD.json       … CVE ごとの項目と要約（vuln-check-local 互換の items も含む）
  docs/reports/YYYY-MM-DD.md … 日次レポート（新規・続報・要約なしが1件もない日は作らない）
  docs/index.md              … ホーム（直近30日の一覧と月別アーカイブへのリンク）
  docs/archive/YYYY-MM.md    … 月別アーカイブ
  docs/assets/search-index.json … 検索ページ（docs/search.md）用の全項目のデータ
（docs/how-to-read.md・docs/search.md は手書きのページで、ここでは作らない）

速報（collect.py --mode today）のときは data/ には書かず、次の2つだけを作る（翌朝の確定で消える）:
  state/today.json           … 速報の data（翌朝の確定で要約を引き継ぐため）
  docs/reports/today.md      … 速報のレポート（「暫定」と表示する）
"""
from __future__ import annotations

import html
import json
import os
import re
import sys
from datetime import date as Date, datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import entries as E  # noqa: E402
import epss as P  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "work"
DATA = ROOT / "data"
DOCS = ROOT / "docs"
REPORTS = DOCS / "reports"
ARCHIVE = DOCS / "archive"
TODAY_DATA = ROOT / "state" / "today.json"
TODAY_REPORT = REPORTS / "today.md"
CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
MAX_ENTRIES = CONFIG["max_entries_per_day"]
MAX_SUMMARIES = CONFIG.get("max_summaries_per_day")
LIMIT_NOTE = f"1日 {MAX_ENTRIES} 件。同じ製品はまとめて1件" + (f"、CVE の総数は {MAX_SUMMARIES} 件まで" if MAX_SUMMARIES else "")
JST = timezone(timedelta(hours=9))
INDEX_RECENT_DAYS = 30  # ホームに表示する日数（それより前は月別アーカイブから辿る）

SOURCE_LABEL = {"kev": "CISA KEV", "jvn": "JVN iPedia", "ghsa": "GitHub Advisory"}
ALERT_LABEL = {"jpcert": "JPCERT/CC", "ipa": "IPA"}
SSVC_EXPLOITATION = {"active": "🚨 悪用を確認", "poc": "💥 PoC（実証コード）が公開", "none": "悪用・PoC は確認されていない"}
SSVC_AUTOMATABLE = {"yes": "攻撃を自動化できる", "no": "攻撃の自動化は難しい"}
SSVC_IMPACT = {"total": "システム全体を制御される", "partial": "影響は一部にとどまる"}
SOURCE_SHORT = {"kev": "KEV", "jvn": "JVN", "ghsa": "GHSA"}
PRIORITY_BADGE = {"緊急": "🔴 緊急", "高": "🟠 高", "中": "🟡 中", "低": "⚪ 低"}
SORT_SCRIPT = '<script src="{prefix}assets/js/table-sort.js"></script>'  # 表の見出しで並べ替える


def priority_cell(priority: str) -> str:
    """優先度のセル。並べ替えで 緊急→高→中→低 の順になるよう data-sort を付ける。"""
    return f'<span data-sort="{E.PRIORITY_ORDER[priority]}">{PRIORITY_BADGE[priority]}</span>'


def sort_entries(entries: list[dict]) -> list[dict]:
    """表示順: 優先度（緊急→低）、同じ優先度の中は KEV 掲載 → JPCERT/CC 調整分 → 深刻度 → CVSS。"""
    return sorted(entries, key=lambda e: (E.PRIORITY_ORDER[e["summary"]["priority"]], E.entry_rank(e)))


FOLLOWUP_KIND = {"jvn": "JVN iPedia に掲載", "ghsa": "GitHub Advisory に掲載"}  # KEV・SSVC・EPSS は悪用の欄に出す


def short_date(d: str) -> str:
    return f"{int(d[5:7])}/{int(d[8:10])}"


def updates_of(entry: dict) -> list[dict]:
    """後日の続報（KEV・SSVC・EPSS）の書き足し。日付順。"""
    return sorted((u for u in entry.get("updates") or [] if u.get("kind") in E.UPDATE_KINDS), key=lambda u: u["date"])


def raised_priority(entry: dict) -> str | None:
    """後日の続報で引き上げた優先度（引き上げていなければ None）。"""
    prio = None
    for u in updates_of(entry):
        if u["priority_to"] != u["priority_from"]:
            prio = E.higher(u["priority_to"], prio)
    return prio


def raised_note(entry: dict) -> str:
    """一覧の優先度に付ける「 → 🟠 高（12/10）」。日付は、その優先度に上がった日。"""
    raised = raised_priority(entry)
    if not raised or raised == entry["summary"]["priority"]:
        return ""
    day = next(u["date"] for u in updates_of(entry) if u["priority_to"] == raised)
    return f" → {PRIORITY_BADGE[raised]}（{short_date(day)}）"


def ssvc_label(ssvc: dict) -> str:
    """SSVC の続報の理由。"""
    return {2: "悪用が確認されました", 1: "PoC（実証コード）が公開されました"}.get(
        E.ssvc_rank(ssvc), "攻撃を自動化でき、影響が全面的と評価されました")


def priority_change(x: dict) -> str:
    """「🟡 中 → 🟠 高」。変わらなければ「🟠 高（変わらず）」。"""
    a, b = x["priority_from"], x["priority_to"]
    return f"{PRIORITY_BADGE[a]} → {PRIORITY_BADGE[b]}" if a != b else f"{PRIORITY_BADGE[b]}（変わらず）"


def update_note(u: dict) -> str:
    change = (f'優先度を {PRIORITY_BADGE[u["priority_from"]]} から {PRIORITY_BADGE[u["priority_to"]]} に引き上げ'
              if u["priority_to"] != u["priority_from"] else f'優先度は {PRIORITY_BADGE[u["priority_to"]]} のまま')
    link = f'[{short_date(u["date"])}]({u["date"]}.html#exploited)'
    if u["kind"] == "kev":
        return f'{link} に {esc(u["cve"])} が CISA KEV に追加され（悪用確認済み）、{change}'
    if u["kind"] == "ssvc":
        return f'{link} に {esc(u["cve"])} の CISA の評価が更新され（{ssvc_label(u["ssvc"])}）、{change}'
    return f'{link} に {esc(u["cve"])} の EPSS が {P.fmt(u)}に上昇し、{change}'


def esc(text) -> str:
    """Markdown/Liquid/HTML として解釈されないようにエスケープする。"""
    s = html.escape(str(text or ""), quote=False)
    return (s.replace("{", "&#123;").replace("}", "&#125;")
             .replace("|", "&#124;").replace("\n", " "))


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"[warn] {path.name} を読めませんでした: {e}", file=sys.stderr)
        return None


def month_label(ym: str) -> str:
    y, m = ym.split("-")
    return f"{y}年{int(m)}月"


def anchor(key: str) -> str:
    return key.lower()


def sources_cell(entry: dict) -> str:
    """情報源のバッジ（KEV 掲載は 🚨 付き）。"""
    names = []
    for src in ("kev", "jvn", "ghsa"):
        if any(s["source"] == src for s in entry["sources"]):
            names.append("🚨KEV" if src == "kev" else SOURCE_SHORT[src])
    if "kev" not in [s["source"] for s in entry["sources"]] and any(E.is_kev(s) for s in entry["sources"]):
        names.insert(0, "🚨KEV掲載済み")
    if any(E.has_alert(s) for s in entry["sources"]):
        names.insert(0, "🇯🇵注意喚起")
    exploitation = {E.ssvc_exploitation(s) for s in entry["sources"]}
    if "poc" in exploitation and "active" not in exploitation:
        names.append("💥PoC")
    return " ・ ".join(names)


def entry_alerts(entry: dict) -> list[dict]:
    return list({a["url"]: a for s in entry["sources"] for a in (s.get("extra") or {}).get("alerts") or []}.values())


def entry_ssvc(entry: dict) -> dict | None:
    found = [x for x in ((s.get("extra") or {}).get("ssvc") for s in entry["sources"]) if x]
    return min(found, key=lambda v: E.SSVC_RANK.get(v.get("exploitation"), 9)) if found else None


def doc_has_content(doc: dict) -> bool:
    """日次レポートを作るか（新規・続報・要約なし・国内の注意喚起・ニュースのどれかがある）。"""
    return bool(doc["entries"] or doc["followups"] or doc["overflow_entries"] or doc.get("alerts") or doc.get("news"))


def kev_info(entry: dict) -> dict | None:
    for s in entry["sources"]:
        if s["source"] == "kev":
            ex = s.get("extra") or {}
            return {"cve": s["id"], "date_added": s.get("published"), "due_date": ex.get("due_date"),
                    "ransomware": ex.get("ransomware"), "references": ex.get("references") or []}
    for s in entry["sources"]:
        if (s.get("extra") or {}).get("kev"):
            return s["extra"]["kev"]
    return None


def is_exploited(entry: dict) -> bool:
    """悪用が確認されているか（KEV 掲載、または CISA の SSVC が active）。"""
    return any(E.is_kev(s) or E.ssvc_exploitation(s) == "active" for s in entry["sources"])


def exploited_by(entry: dict) -> str:
    """悪用を確認した情報源と日付（日付がなければ名前だけ）。"""
    info = kev_info(entry)
    name, day = ("CISA KEV", info.get("date_added")) if info else ("CISA SSVC", (entry_ssvc(entry) or {}).get("date"))
    return f"{name}（{esc(day)}）" if day else name


REMOTE_MARK = "🌐"  # 認証なし・ユーザー操作なしでネットワークから攻撃できる


def remote_mark(entries: list[dict]) -> str:
    """一覧の概要の前に付ける印（いずれかの entry が認証なしでネットワークから攻撃できれば）。"""
    return f"{REMOTE_MARK} " if any((E.attack_conditions(e) or {}).get("remote_unauth") for e in entries) else ""


def link_label(url: str) -> str:
    """リンクの表示名（ホスト名）。"""
    host = re.sub(r"^https?://", "", url).split("/")[0]
    return host.removeprefix("www.") or url


def display_units(entries: list[dict]) -> list[tuple[str | None, list[dict]]]:
    """表示の単位。同じグループの entry は、そのグループで最初に出る位置にまとめる。"""
    units: list[tuple[str | None, list[dict]]] = []
    index: dict[str, int] = {}
    for e in entries:
        g = e.get("group")
        if g and g in index:
            units[index[g]][1].append(e)
            continue
        if g:
            index[g] = len(units)
        units.append((g, [e]))
    return [(g if len(es) >= 2 else None, es) for g, es in units]


def source_link(s: dict) -> str:
    meta = [SOURCE_SHORT[s["source"]]]
    if s.get("cvss"):
        meta.append(f'CVSS {s["cvss"]}')
    return f'[{esc(s["id"])}]({s["url"]})（{" ".join(meta)}）'


# ---------------------------------------------------------------- 日次レポート

def render_report(doc: dict, flash: bool = False) -> str:
    d, followups, overflow = doc["date"], doc["followups"], doc["overflow_entries"]
    entries = sort_entries(doc["entries"])
    kev_followups = [f for f in followups if f["item"]["source"] == "kev"]
    ssvc_followups = [f for f in followups if f["item"]["source"] == "ssvc"]
    active_followups = [f for f in ssvc_followups if E.ssvc_rank(f["item"]["extra"]["ssvc"]) == 2]
    likely_followups = [f for f in ssvc_followups if f not in active_followups]  # PoC 公開など
    title = f"脆弱性情報 速報 {d}（暫定）" if flash else f"脆弱性情報まとめ {d}"
    lines = [
        "---", "layout: default", f'title: "{title}"', "---", "",
        f"# {title}", "",
        f"[← ホームに戻る](../) ／ [{month_label(d[:7])}の一覧](../archive/{d[:7]}.html) ／ [読み方と用語集](../how-to-read.html) ／ [🔍 検索](../search.html)", "",
    ]
    if flash:
        lines += [f"> ⏳ **暫定版です。** {d} の 0:00 から {doc.get('generated_at_jst') or '作成時点'} までの分です。"
                  "翌朝 7:00 ごろの実行で確定版に置き換わります。構成や要約は確定版で変わることがあります。", ""]
    if doc.get("errors"):
        lines += ["> ⚠️ 取得に失敗した情報源があります: " + esc("; ".join(doc["errors"])), ""]
    if entries and not all(e["summary"].get("generated") for e in entries):
        lines += ["> ℹ️ 一部の項目は日本語要約を生成できなかったため、原文を表示しています。", ""]

    if doc.get("overview"):
        lines += ["## 今日のポイント", "", esc(doc["overview"]), ""]
    elif not entries and not overflow:
        # CVE がない日は要約の overview がないので、固定の文を出す（「何もない日」と読まれないように）
        note = "新規の脆弱性（CVE）はありません。"
        others = [name for name, has in [("続報", followups), ("国内の注意喚起", doc.get("alerts")),
                                         ("インシデント・ニュース", doc.get("news"))] if has]
        if others:
            note += f"{'、'.join(others)}はあるので、下の欄を確認してください。"
        lines += ["## 今日のポイント", "", note, ""]

    alerts = doc.get("alerts") or []
    n_news = news_count(doc)
    exploited = [e for e in entries if is_exploited(e)]
    epss_followups = [f for f in followups if f["item"]["source"] == "epss"]
    other_followups = [f for f in followups if f["item"]["source"] not in E.UPDATE_KINDS]  # 悪用の欄に出したものは除く
    n_before = len(kev_followups) + len(ssvc_followups) + len(epss_followups)
    n_exploited = len(exploited) + n_before
    # 目次を兼ねるので、下の各欄と同じ順にする
    rows = [
        ("🚨 悪用の確認・可能性の増大", n_exploited, "exploited",
         f"新規 {len(exploited)}・以前に掲載 {n_before}"),
        ("🇯🇵 国内の注意喚起", len(alerts), "alerts", "JPCERT/CC・IPA"),
        ("📰 インシデント・ニュース", n_news, "news", "CVE の有無によらない報道など"),
        ("新規の脆弱性", len(entries), "list", "CVE ごとにまとめた件数"),
        ("続報", len(other_followups), "followups", "以前に載せた CVE の新しい情報。悪用に関するものは上の欄"),
        ("要約なし", len(overflow), "overflow", f"上限: {LIMIT_NOTE}"),
    ]
    lines += ["| 区分 | 件数 |", "|---|---|"]
    lines += [f"| {section_link(label, n, target)}（{note}） | {n} |" for label, n, target, note in rows if n]
    lines.append("")

    if n_exploited:
        lines += ['<h2 id="exploited">🚨 悪用の確認・可能性の増大</h2>', ""]
    if exploited or kev_followups or active_followups:
        lines += ["### 悪用が確認された脆弱性", "",
                  "| CVE | 内容 | 悪用の確認 | 掲載 |", "|---|---|---|---|"]
        for e in exploited:
            lines.append(f'| [{esc(e["key"])}](#{anchor(e["key"])}) | {esc(e["summary"]["title_ja"])} | '
                         f'{exploited_by(e)} | 新規 |')
        for f in kev_followups:
            it, o = f["item"], f["original"]
            lines.append(f'| [{esc(o["cve"])}]({it["url"]}) | {esc(it["title"])} | CISA KEV（{esc(it.get("published"))}） | '
                         f'[{o["date"]}]({o["date"]}.html#{anchor(o["key"])}) に掲載 |')
        for f in active_followups:
            it, o = f["item"], f["original"]
            day = it["extra"]["ssvc"].get("date")
            lines.append(f'| [{esc(o["cve"])}]({it["url"]}) | {esc(it["title"])} | CISA SSVC{f"（{esc(day)}）" if day else ""} | '
                         f'[{o["date"]}]({o["date"]}.html#{anchor(o["key"])}) に掲載 |')
        lines.append("")
    if epss_followups or likely_followups:
        lines += ["### 📈 以前に載せた脆弱性で、悪用される可能性が高まったもの", "",
                  "EPSS（今後30日以内に悪用される確率の推定値）が上の段階に上がった項目と、CISA の評価（SSVC）で "
                  "PoC の公開などが後から分かった項目です。", "",
                  "| CVE | 変化 | 優先度 | 最初に載せた日 |", "|---|---|---|---|"]
        for f in likely_followups + epss_followups:
            it, o = f["item"], f["original"]
            ex = it["extra"]
            what = f'EPSS {P.fmt(ex["epss"])}' if it["source"] == "epss" else esc(ssvc_label(ex["ssvc"]))
            lines.append(f'| [{esc(o["cve"])}]({it["url"]}) | {what} | {priority_change(ex)} | '
                         f'[{o["date"]}]({o["date"]}.html#{anchor(o["key"])}) |')
        lines.append("")

    if alerts:
        lines += ['<h2 id="alerts">🇯🇵 国内の注意喚起（JPCERT/CC・IPA）</h2>', "",
                  "国内で特に対応が呼びかけられているものです。関連する項目は優先度を「高」以上にしています。", "",
                  "| 発行元 | 注意喚起 | 日付 | 関連する項目 |", "|---|---|---|---|"]
        for a in alerts:
            related = " ".join(
                f'[{esc(r["cve"])}](#{anchor(r["key"])})' if r["date"] == d
                else f'[{esc(r["cve"])}]({r["date"]}.html#{anchor(r["key"])})（{short_date(r["date"])}）'
                for r in a.get("related") or []) or "-"
            title = esc(a["title"]) + ("（更新）" if a.get("updated") else "")
            lines.append(f'| {ALERT_LABEL.get(a["source"], esc(a["source"]))} | [{title}]({a["url"]}) | '
                         f'{esc(a.get("date") or "-")} | {related} |')
        lines.append("")

    lines += render_news(doc)

    if entries:
        units = display_units(entries)
        groups = doc.get("groups") or {}
        lines += ['<h2 id="list">新規の脆弱性</h2>', ""]
        lines += source_count_table(entries, followups, overflow)
        lines += [f"{REMOTE_MARK} は、認証なし・ユーザー操作なしでネットワークから攻撃できるものです（CVSS による）。"
                  "同じ製品の項目は1行にまとめています。", "",
                  "| 優先度 | CVE / ID | 概要 | 情報源 |", "|---|---|---|---|"]
        for gid, es in units:
            if gid:
                lines.append(group_row(gid, groups.get(gid) or {}, es))
                continue
            e = es[0]
            s = e["summary"]
            lines.append(f'| {priority_cell(s["priority"])}{raised_note(e)} | [{esc(e["key"])}](#{anchor(e["key"])}) | '
                         f'{remote_mark(es)}{esc(s["title_ja"])} | {sources_cell(e)} |')
        lines += ["", "## 新規の脆弱性の詳細", ""]
        for gid, es in units:
            lines += render_group(gid, groups.get(gid) or {}, es) if gid else render_entry(es[0])

    if other_followups:
        lines += ['<h2 id="followups">続報</h2>', "", "以前に載せた CVE について、別の情報源から新しく出た情報です。", "",
                  "| 種類 | CVE | 内容 | 最初に載せた日 |", "|---|---|---|---|"]
        for f in other_followups:
            it, o = f["item"], f["original"]
            lines.append(f'| {FOLLOWUP_KIND[it["source"]]} | [{esc(o["cve"])}]({it["url"]}) | {esc(it["title"])} | '
                         f'[{o["date"]}]({o["date"]}.html#{anchor(o["key"])}) |')
        lines.append("")

    if overflow:
        lines += ['<h2 id="overflow">上限を超えた項目（要約なし）</h2>', "",
                  f"1日に要約する件数の上限（{LIMIT_NOTE}）を超えた分です。"
                  "原文のタイトルとリンクだけを載せています。", "",
                  "| CVSS | CVE / ID | タイトル | 情報源 |", "|---|---|---|---|"]
        for e in sorted(overflow, key=lambda x: -max((s.get("cvss") or 0) for s in x["sources"])):
            first = e["sources"][0]
            cvss = max((s.get("cvss") or 0) for s in e["sources"]) or "-"
            links = " ".join(f'[{esc(s["id"])}]({s["url"]})' for s in e["sources"])
            # 続報からリンクできるように、行にもアンカーを付ける
            notes = "".join(f"<br>📈 {update_note(u)}" for u in updates_of(e))
            lines.append(f'| {cvss} | <a id="{esc(anchor(e["key"]))}"></a>{esc(e["key"])}（{links}） | '
                         f'{esc(first["title"])}{notes} | {sources_cell(e)} |')
        lines.append("")
    lines.append(SORT_SCRIPT.format(prefix="../"))
    return "\n".join(lines) + "\n"


NEWS_INTRO = ("CVE が付いていないものも含めた、セキュリティ全般の事件・ニュースです。"
              "記事の見出しと抜粋をもとに要約しているので、詳しくは出典の記事を確かめてください。")


def news_count(doc: dict) -> int:
    """ニュースの件数（要約があれば話題の数、なければ記事の数）。"""
    topics = doc.get("news_topics")
    return len(topics) if topics is not None and doc.get("news") else len(doc.get("news") or [])


def news_kind(a: dict) -> str:
    return "公式" if a.get("official") else "報道"


def attr(url: str) -> str:
    """HTML の属性値に入れる URL（収集時に http(s) だけにしてある）。"""
    return html.escape(url, quote=True).replace("{", "%7B").replace("}", "%7D")


def render_news(doc: dict) -> list[str]:
    """インシデント・ニュースの欄。リンクは収集した記事の URL だけを使う（Claude の出力からは取らない）。"""
    arts = sorted(doc.get("news") or [], key=lambda a: a.get("published") or "", reverse=True)
    if not arts:
        return []
    lines = ['<h2 id="news">📰 インシデント・ニュース</h2>', ""]
    topics = doc.get("news_topics")
    if topics is None:
        lines += ["CVE が付いていないものも含めた、セキュリティ全般の事件・ニュースです。"
                  "日本語の要約を生成できなかったため、記事の見出しをそのまま載せています。", "",
                  "| 公開日 | 見出し | 出典 |", "|---|---|---|"]
        for a in arts:
            lines.append(f'| {esc(a.get("date") or "-")} | [{esc(a["title"])}]({a["url"]}) | '
                         f'{esc(a.get("source_name"))}（{news_kind(a)}） |')
        return lines + [""]
    by_key = {E.news_key(a): a for a in arts}
    lines += [NEWS_INTRO, ""]
    if topics:
        lines += ["| 優先度 | 話題 | 出典 |", "|---|---|---|"]
        for t in sorted(topics, key=lambda t: E.PRIORITY_ORDER.get(t["priority"], 9)):
            body = f'<a id="{esc(anchor(t["key"]))}"></a>**{esc(t["title_ja"])}**<br>{esc(t["summary_ja"])}'
            if t.get("impact_ja"):
                body += f'<br>影響: {esc(t["impact_ja"])}'
            links = "<br>".join(f'[{esc(by_key[k].get("source_name"))}]({by_key[k]["url"]})（{news_kind(by_key[k])}）'
                                for k in t["items"] if k in by_key)
            lines.append(f'| {priority_cell(t["priority"])} | {body} | {links or "-"} |')
        lines.append("")
    used = {k for t in topics for k in t["items"]}
    rest = [a for k, a in by_key.items() if k not in used]
    if rest:
        lines += [f"<details><summary>要約に含めなかった記事（{len(rest)}件）</summary>", "", "<ul>"]
        lines += [f'<li><a href="{attr(a["url"])}">{esc(a["title"])}</a>（{esc(a.get("source_name"))}・{news_kind(a)}）</li>'
                  for a in rest]
        lines += ["</ul>", "</details>", ""]
    return lines


def section_link(label: str, n: int, target: str) -> str:
    """区分名のセル。1件以上あれば、その節へのリンクにする。"""
    return f"[{label}](#{target})" if n else label


def source_count_table(entries: list[dict], followups: list[dict], overflow: list[dict]) -> list[str]:
    """情報源ごとの件数の表。1つの CVE が複数の情報源に載ることがあるので、合計は区分ごとの件数と一致しない。"""
    def has(e: dict, src: str) -> bool:
        return any(s["source"] == src for s in e["sources"])

    header = "| 情報源 | 新規 | 続報 |" + (" 要約なし |" if overflow else "")
    lines = [header, "|---|---|---|" + ("---|" if overflow else "")]
    for src, label in SOURCE_LABEL.items():
        row = (f"| {label} | {sum(has(e, src) for e in entries)} | "
               f'{sum(f["item"]["source"] == src for f in followups)} |')
        if overflow:
            row += f" {sum(has(e, src) for e in overflow)} |"
        lines.append(row)
    for src, label in (("ssvc", "CISA SSVC（PoC 公開・悪用確認など）"), ("epss", "EPSS（悪用の可能性の上昇）")):
        n = sum(f["item"]["source"] == src for f in followups)
        if n:
            lines.append(f"| {label} | - | {n} |" + (" - |" if overflow else ""))
    return lines + ["", "※ 1つの CVE が複数の情報源に載っている場合は、それぞれの情報源で数えています。", ""]


def best_priority(entries: list[dict]) -> str:
    return min((e["summary"]["priority"] for e in entries), key=E.PRIORITY_ORDER.get)


def group_title(g: dict, entries: list[dict]) -> str:
    title = (g.get("summary") or {}).get("title_ja") or E.fallback_group_title(g)
    return f"{title}（{len(entries)}件）"


def group_row(gid: str, g: dict, entries: list[dict]) -> str:
    """一覧で、同じ製品の entry をまとめた1行。"""
    links = "<br>".join(f'[{esc(e["key"])}](#{anchor(e["key"])})' for e in entries[:3])
    if len(entries) > 3:
        links += f'<br>[ほか {len(entries) - 3}件](#{gid})'
    return (f'| {priority_cell(best_priority(entries))} | {links} | '
            f'{remote_mark(entries)}[{esc(group_title(g, entries))}](#{gid}) | '
            f'{sources_cell({"sources": [x for e in entries for x in e["sources"]]})} |')


def render_group(gid: str, g: dict, entries: list[dict]) -> list[str]:
    """同じ製品の entry をまとめた節（グループの要約のあとに、各 entry の詳細を1段下げて並べる）。"""
    s = g.get("summary") or {}
    lines = [f'<h3 id="{esc(gid)}">{PRIORITY_BADGE[best_priority(entries)]} {esc(group_title(g, entries))}</h3>', "",
             f'- **製品**: {esc(g.get("product"))}']
    if s.get("summary_ja"):
        lines.append(f'- **全体の概要**: {esc(s["summary_ja"])}')
    if s.get("action_ja"):
        lines.append(f'- **全体の対応**: {esc(s["action_ja"])}')
    lines.append("- **含まれる項目**: " + " ／ ".join(
        f'{PRIORITY_BADGE[e["summary"]["priority"]]} [{esc(e["key"])}](#{anchor(e["key"])})' for e in entries))
    lines.append("")
    for e in entries:
        lines += render_entry(e, level=4)
    return lines


def critical_warning(e: dict) -> str | None:
    """CVSS 9.0 以上なのに、要約に警戒を促す文がない項目（書かせる前の日や、要約できなかったもの）に足す1行。"""
    if e["summary"].get("warned") or not any(E.is_critical(s) for s in e["sources"]):
        return None
    updates = updates_of(e)
    rank = max(E.ssvc_rank(x) for x in [entry_ssvc(e), *(u.get("ssvc") for u in updates)])
    if is_exploited(e) or rank == 2 or any(u["kind"] == "kev" for u in updates):
        text = "すでに悪用が確認されています。使っている製品なら、直ちに確認・対応してください"
    elif rank == 1:
        text = "PoC（実証コード）が公開されており、攻撃に転用されやすい状態です。使っている製品なら、早めに対応してください"
    else:
        text = "悪用の情報がなくても、攻撃が始まる場合に備えて警戒してください"
    return f"- **⚠️ CVSS 9.0 以上**: 深刻度が最も高い区分です。{text}"


def render_entry(e: dict, level: int = 3) -> list[str]:
    s = e["summary"]
    lines = [
        f'<h{level} id="{esc(anchor(e["key"]))}">{PRIORITY_BADGE[s["priority"]]} {esc(s["title_ja"])}</h{level}>', "",
        f'- **CVE**: {esc(", ".join(e["cves"])) if e["cves"] else "なし"}',
        f'- **情報源**: {" ／ ".join(source_link(x) for x in e["sources"])}',
        f'- **概要**: {esc(s["summary_ja"])}',
        f'- **影響範囲**: {esc(s["affected_ja"])}',
        f'- **対応**: {esc(s["action_ja"])}',
    ]
    warning = critical_warning(e)
    if warning:
        lines.insert(lines.index(f'- **概要**: {esc(s["summary_ja"])}') + 1, warning)
    ac = E.attack_conditions(e)
    if ac:
        mark = f"{REMOTE_MARK} " if ac["remote_unauth"] else ""
        lines.append(f'- **攻撃条件**: {mark}{esc("・".join(ac["labels"]))}（`{esc(ac["vector"])}`）')
    cwes = E.entry_cwes(e)
    if cwes:
        lines.append("- **弱点の種類**: " + "、".join(
            f'[{esc(c)}](https://cwe.mitre.org/data/definitions/{c.split("-")[-1]}.html)' if re.fullmatch(r"CWE-\d+", c)
            else esc(c) for c in cwes))
    for a in entry_alerts(e):
        lines.append(f'- **🇯🇵 国内の注意喚起**: [{ALERT_LABEL.get(a["source"], esc(a["source"]))}: {esc(a["title"])}]({a["url"]})'
                     f'（{esc(a.get("date") or "-")}）')
    sv = entry_ssvc(e)
    if sv:
        parts = [SSVC_EXPLOITATION.get(sv.get("exploitation"), esc(sv.get("exploitation"))),
                 SSVC_AUTOMATABLE.get(sv.get("automatable")), SSVC_IMPACT.get(sv.get("technical_impact"))]
        lines.append(f'- **悪用の状況（CISA の評価）**: {" ／ ".join(x for x in parts if x)}'
                     f'（{esc(sv["cve"])}、{esc(sv.get("date") or "-")} 時点）')
    k = kev_info(e)
    if k:
        lines.append(f'- **🚨 CISA KEV 掲載（悪用確認済み）**: {esc(k.get("cve"))} は {esc(k.get("date_added"))} に追加 ／ '
                     f'CISA 対応期限 {esc(k.get("due_date"))} ／ ランサムウェアでの悪用: {esc(k.get("ransomware"))}')
        refs = k.get("references") or []
        if refs:
            lines.append("- **ベンダー情報**: " + " ／ ".join(f"[{esc(link_label(u))}]({u})" for u in refs))
    ee = E.entry_epss(e)
    if ee:
        lines.append(f'- **EPSS**: {esc(ee["cve"])} は {P.fmt(ee)}（{esc(ee["date"])} 時点。今後30日以内に悪用される確率の推定値）')
    for u in updates_of(e):
        lines.append(f"- **📈 続報**: {update_note(u)}")
    if any((x.get("extra") or {}).get("jpcert") for x in e["sources"]):
        lines.append("- **JPCERT/CC 調整済み**: 開発者と JPCERT/CC が調整して公開した情報です（国内製品が中心のため CVSS によらず掲載）")
    pkgs = [p for x in e["sources"] for p in (x.get("extra") or {}).get("packages") or []]
    if pkgs:
        lines.append("- **パッケージ**: " + " ／ ".join(
            f'{esc(p["ecosystem"])}:{esc(p["name"])} {esc(p.get("vulnerable"))}'
            + (f'（修正: {esc(p["patched"])}）' if p.get("patched") else "（修正版なし）") for p in pkgs))
    for p in e.get("previous") or []:
        lines.append(f'- **一部は以前に掲載**: {esc(p["cve"])} は [{p["date"]}]({p["date"]}.html#{anchor(p["key"])}) に載せています')
    lines.append("")
    return lines


# ---------------------------------------------------------------- ホーム・月別アーカイブ

def load_days() -> list[dict]:
    """data/*.json から日ごとの件数を集計する（新しい日付順）。"""
    days = []
    for path in sorted(DATA.glob("*.json"), reverse=True):
        doc = load_json(path) or {}
        entries = doc.get("entries") or []
        days.append({
            "date": path.stem,
            "total": len(entries),
            "followups": len(doc.get("followups") or []),
            "overflow": len(doc.get("overflow_entries") or []),
            "errors": len(doc.get("errors") or []),
            "alerts": len(doc.get("alerts") or []),
            "news": news_count(doc),
            "ruled": doc.get("priority_rule") == E.PRIORITY_RULE,
            "urgent": sum(1 for e in entries if (e.get("summary") or {}).get("priority") == "緊急"),
            "high": sum(1 for e in entries if (e.get("summary") or {}).get("priority") == "高"),
        })
    return days


def has_report(d: dict) -> bool:
    return bool(d["total"] or d["followups"] or d["overflow"] or d.get("alerts") or d.get("news"))


def day_table(days: list[dict], prefix: str) -> list[str]:
    lines = ["| 日付 | 件数 | 🔴 緊急 | 🟠 高 |", "|---|---|---|---|"]
    for d in days:
        notes = [f'続報 {d["followups"]}'] if d["followups"] else []
        if d["overflow"]:
            notes.append(f'要約なし {d["overflow"]}')
        if d.get("alerts"):
            notes.append(f'🇯🇵注意喚起 {d["alerts"]}')
        if d.get("news"):
            notes.append(f'📰ニュース {d["news"]}')
        if has_report(d):
            date_cell = f'[{d["date"]}]({prefix}reports/{d["date"]}.html)'
        else:  # 0件の日はレポートを作らないので、リンクなしで行だけ出す
            date_cell = d["date"]
            if d["errors"]:
                notes.append("⚠️ 一部の情報源を取得できず")
        total = str(d["total"]) + (f'（{"・".join(notes)}）' if notes else "")
        lines.append(f'| {date_cell} | {total} | {d["urgent"]} | {d["high"]} |')
    return lines


def rule_note(days: list[dict], prefix: str) -> list[str]:
    """優先度の基準を変えた日をまたぐ一覧に付ける注記（以前の基準の日か、今の基準の日しかなければ付けない）。"""
    old = [d["date"] for d in days if not d["ruled"] and d["total"]]
    if not old or not any(d["ruled"] for d in days):
        return []
    return [f"※ {max(old)} までの優先度は以前の基準（CVSS 中心）で決めたものです。それより後の日とは、"
            f"🔴 緊急・🟠 高の件数を比べられません（→ [優先度の決め方]({prefix}how-to-read.html#priority)）。", ""]


def front_matter(title: str) -> list[str]:
    return ["---", "layout: default", f'title: "{title}"', "---", ""]


def render_index(days: list[dict], months: dict[str, list[dict]]) -> str:
    if days:
        cutoff = (Date.fromisoformat(days[0]["date"]) - timedelta(days=INDEX_RECENT_DAYS - 1)).isoformat()
        recent = [d for d in days if d["date"] >= cutoff]
    else:
        recent = []
    lines = front_matter("脆弱性情報 日次まとめ") + [
        "# 脆弱性情報 日次まとめ", "",
        "CISA KEV・JVN iPedia・GitHub Advisory の新着情報を毎日自動で収集し、CVE ごとにまとめて日本語で要約しています。", "",
        "用語や優先度の意味、読む手順は [まとめの読み方と用語集](how-to-read.html) にまとめています。", "",
        "過去の項目は [🔍 検索ページ](search.html) で CVE 番号・製品名・期間などから探せます。", "",
        *flash_link(days),
        f"## 直近{INDEX_RECENT_DAYS}日", "",
        *day_table(recent, ""), "",
        *rule_note(days, ""),
        "## 月別アーカイブ", "",
        "| 月 | 日数 | 件数 | 🔴 緊急 | 🟠 高 |", "|---|---|---|---|---|",
    ]
    for ym, ds in months.items():
        lines.append(f"| [{month_label(ym)}](archive/{ym}.html) | {len(ds)} | {sum(d['total'] for d in ds)} | "
                     f"{sum(d['urgent'] for d in ds)} | {sum(d['high'] for d in ds)} |")
    lines += ["", SORT_SCRIPT.format(prefix="")]
    return "\n".join(lines) + "\n"


def flash_link(days: list[dict]) -> list[str]:
    """速報があれば、ホームの先頭近くにリンクを出す（確定済みの日より新しいものだけ）。"""
    doc = load_json(TODAY_DATA) if TODAY_DATA.exists() else None
    if not doc or (days and doc["date"] <= days[0]["date"]) or not TODAY_REPORT.exists():
        return []
    n = len(doc.get("entries") or [])
    return [f"> ⏳ **速報（暫定）**: [{doc['date']} の 0:00 から {doc.get('generated_at_jst') or ''} までの分]"
            f"(reports/today.html)（{n}件）。翌朝の実行で確定します。", ""]


def clear_flash(upto: str) -> None:
    """upto 以前の日の速報を消す（確定した日の速報は残さない）。"""
    doc = load_json(TODAY_DATA) if TODAY_DATA.exists() else None
    if doc is not None and doc.get("date", "") <= upto:
        TODAY_DATA.unlink(missing_ok=True)
        TODAY_REPORT.unlink(missing_ok=True)
        print(f"[info] {doc.get('date')} の速報を消しました（確定済み）")


def render_month(ym: str, days: list[dict]) -> str:
    lines = front_matter(f"脆弱性情報 {month_label(ym)}") + [
        f"# 脆弱性情報 {month_label(ym)}", "", "[← ホームに戻る](../) ／ [🔍 検索](../search.html)", "", *day_table(days, "../"),
        "", *rule_note(days, "../"), SORT_SCRIPT.format(prefix="../"),
    ]
    return "\n".join(lines) + "\n"


def render_site() -> None:
    """ホームと月別アーカイブを data/*.json から作り直す。"""
    days = load_days()
    for d in days:
        stale = REPORTS / f'{d["date"]}.md'
        if not has_report(d) and stale.exists():
            stale.unlink()
            print(f"[info] 0件の日のレポートを削除: {stale.relative_to(ROOT)}")
    months: dict[str, list[dict]] = {}
    for d in days:
        months.setdefault(d["date"][:7], []).append(d)
    ARCHIVE.mkdir(parents=True, exist_ok=True)
    for ym, ds in months.items():
        (ARCHIVE / f"{ym}.md").write_text(render_month(ym, ds), encoding="utf-8")
    (DOCS / "index.md").write_text(render_index(days, months), encoding="utf-8")
    write_search_index()


# ---------------------------------------------------------------- 検索用データ

def search_record(d: str, e: dict, overflow: bool) -> dict:
    """検索ページ（docs/search.md）用の1件分。サイズを抑えるため、キーは短くし、原文の説明文は入れない。
    d: 掲載日, k: キー（アンカーにも使う）, c: CVE, t: 表示用タイトル, x: 検索だけに使う文（要約・影響範囲・
    原文タイトル・パッケージ名）, p: 優先度（要約なしは空）, v: KEV 掲載, e: EPSS（%）, s: 情報源, o: 要約なし
    """
    src_titles = [s.get("title") or "" for s in e["sources"]]
    pkgs = [p["name"] for s in e["sources"] for p in (s.get("extra") or {}).get("packages") or []]
    ids = [s["id"] for s in e["sources"]]
    if overflow:
        title, extra, prio = src_titles[0], src_titles[1:], ""
    else:
        s = e["summary"]
        title = s["title_ja"]
        extra = [s.get("summary_ja") or "", s.get("affected_ja") or "", *src_titles]
        prio = E.higher(s["priority"], raised_priority(e))  # 続報で引き上げていれば、引き上げ後の優先度
    ee = E.entry_epss(e)
    rec = {
        "d": d, "k": e["key"], "c": e["cves"], "t": title,
        "x": " ".join(dict.fromkeys(x for x in [*extra, *pkgs, *ids] if x)),
        "p": prio, "s": [src for src in ("kev", "jvn", "ghsa") if any(x["source"] == src for x in e["sources"])],
    }
    if any(E.is_kev(x) for x in e["sources"]):
        rec["v"] = 1
    if ee:
        rec["e"] = round(ee["score"] * 100, 1)
    if overflow:
        rec["o"] = 1
    return rec


def news_search_record(d: str, t: dict, arts: dict[str, dict]) -> dict:
    """ニュースの話題の検索用の1件分（n: ニュース。c は空、s は ["news"]）。"""
    items = [arts[k] for k in t["items"] if k in arts]
    x = [t.get("summary_ja") or "", t.get("impact_ja") or "", *(a.get("title") or "" for a in items),
         *(a.get("source_name") or "" for a in items)]
    return {"d": d, "k": t["key"], "c": [], "t": t["title_ja"], "x": " ".join(dict.fromkeys(v for v in x if v)),
            "p": t["priority"], "s": ["news"], "n": 1}


def write_search_index() -> None:
    """data/*.json の全項目（新規・要約なし・ニュースの話題）を docs/assets/search-index.json にまとめる（新しい日付順）。"""
    records = []
    for path in sorted(DATA.glob("*.json"), reverse=True):
        doc = load_json(path)
        if not doc or doc.get("version") != E.VERSION:
            continue
        records += [search_record(doc["date"], e, False) for e in sort_entries(doc["entries"])]
        records += [search_record(doc["date"], e, True) for e in doc["overflow_entries"]]
        arts = {E.news_key(a): a for a in doc.get("news") or []}
        records += [news_search_record(doc["date"], t, arts) for t in doc.get("news_topics") or []]
    out = DOCS / "assets" / "search-index.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(records, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


# ---------------------------------------------------------------- 保存

def finalize_day(draft: dict, summaries: dict | None, flash: bool = False) -> tuple[dict, list[str]]:
    """要約を入れて data と日次レポートを書く。(doc, 問題の一覧) を返す。

    flash（速報）のときは data/ と過去の日には書かず、state/today.json と docs/reports/today.md だけを書く。
    確定のときは、その日の日付で過去の日に書き足した EPSS の続報を消してから書き足し直す（作り直しで重ならないように）。SSVC・KEV の続報も同じ。
    """
    problems: list[str] = []
    summaries = E.sanitize_summaries(summaries)
    draft.pop("mode", None)
    needs_overview = draft.pop("_needs_overview", False)
    pending = [e for e in draft["entries"] if e.get("summary") is None]
    pending_groups = E.pending_groups(draft)
    news_pending = E.news_pending(draft)
    if news_pending:
        if not E.apply_news_topics(draft, summaries):
            problems.append("インシデント・ニュースの日本語要約が生成されませんでした（記事の見出しをそのまま掲載）。")
        elif not draft["news_topics"] and (summaries or {}).get("news"):
            problems.append("インシデント・ニュースの要約に、その日の記事と対応するものがありませんでした（記事の見出しを折りたたんで掲載）。")
    if pending or pending_groups or needs_overview:
        missing = E.apply_summaries(pending, summaries) + E.apply_group_summaries(draft, summaries)
        if summaries is None:
            if pending or pending_groups:
                problems.append(f"日本語要約が生成されませんでした（{len(pending)}件を原文で掲載）。"
                                "Claude のステップが失敗しています。`CLAUDE_CODE_OAUTH_TOKEN` の期限切れや、利用上限に達した可能性があります。")
        elif missing:
            problems.append(f"{len(pending)}件（とグループ）のうち{len(missing)}件の日本語要約が生成されませんでした（原文で掲載）: "
                            + ", ".join(missing[:10]) + (" ほか" if len(missing) > 10 else ""))
        draft["overview"] = (summaries or {}).get("overview") or draft.get("overview")
    for err in draft.pop("_new_errors", []):
        problems.append(f"情報源の取得に失敗しました: `{err}`")

    doc = E.finalize_doc(draft)
    REPORTS.mkdir(parents=True, exist_ok=True)
    if flash:
        doc["generated_at_jst"] = datetime.now(JST).strftime("%H:%M")
        TODAY_DATA.parent.mkdir(exist_ok=True)
        TODAY_DATA.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
        TODAY_REPORT.write_text(render_report(doc, flash=True), encoding="utf-8")
        print(f'[info] 速報: {TODAY_REPORT.relative_to(ROOT)}（新規 {len(doc["entries"])}・続報 {len(doc["followups"])}・'
              f'要約なし {len(doc["overflow_entries"])}）')
        return doc, problems
    DATA.mkdir(exist_ok=True)
    touched = set(E.remove_updates_since(DATA, doc["date"], doc["date"]))
    (DATA / f'{doc["date"]}.json').write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    applied = E.apply_followup_updates(doc, DATA)  # KEV・SSVC・EPSS の続報を元の日にも書き足す
    for d in sorted(touched | set(applied)):
        rerender_day(d)
    for d in applied:
        print(f"[info] KEV・SSVC・EPSS の続報を {d} の項目に書き足しました")
    report = REPORTS / f'{doc["date"]}.md'
    if doc_has_content(doc):
        report.write_text(render_report(doc), encoding="utf-8")
        print(f'[info] report: {report.relative_to(ROOT)}（新規 {len(doc["entries"])}・続報 {len(doc["followups"])}・'
              f'要約なし {len(doc["overflow_entries"])}）')
    else:
        print(f'[info] 新着なし。{doc["date"]} はレポートを作らず、一覧に0件の行だけを出します。')
    return doc, problems


def write_problems(day: str, problems: list[str]) -> None:
    """問題があれば work/problems.md を書き、GitHub Actions に problems=true を渡す（Issue で通知するため）。"""
    path = WORK / "problems.md"
    if problems:
        run_url = ""
        if os.environ.get("GITHUB_RUN_ID"):
            run_url = (f'{os.environ.get("GITHUB_SERVER_URL", "https://github.com")}/'
                       f'{os.environ.get("GITHUB_REPOSITORY", "")}/actions/runs/{os.environ["GITHUB_RUN_ID"]}')
        body = [f"## {day} の実行で問題がありました", ""] + [f"- {p}" for p in problems]
        if run_url:
            body += ["", f"実行ログ: {run_url}"]
        WORK.mkdir(exist_ok=True)
        path.write_text("\n".join(body) + "\n", encoding="utf-8")
        for p in problems:
            print(f"[warn] {p}", file=sys.stderr)
    elif path.exists():
        path.unlink()
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"problems={'true' if problems else 'false'}\n")


def rerender_day(day: str) -> None:
    doc = load_json(DATA / f"{day}.json")
    if doc and doc.get("version") == E.VERSION and doc_has_content(doc):
        (REPORTS / f"{day}.md").write_text(render_report(doc), encoding="utf-8")


def rerender_all() -> int:
    """data/*.json から日次レポートとホーム・月別アーカイブを作り直す（要約はし直さない）。

    照合用の items / overflow_items も、その日の優先度の基準（priority_rule）で作り直し、変わった日のデータは書き直す。
    """
    n = refreshed = 0
    for path in sorted(DATA.glob("*.json")):
        doc = load_json(path)
        if not doc or doc.get("version") != E.VERSION:
            continue
        before = json.dumps(doc, ensure_ascii=False, indent=2)
        after = json.dumps(E.finalize_doc(doc), ensure_ascii=False, indent=2)
        if after != before:
            path.write_text(after, encoding="utf-8")
            refreshed += 1
        if doc_has_content(doc):
            (REPORTS / f'{doc["date"]}.md').write_text(render_report(doc), encoding="utf-8")
            n += 1
    render_site()
    print(f"[info] {n}日分のレポートを作り直しました（照合用の items を書き直したデータ: {refreshed}日分）")
    return 0


def main() -> int:
    if "--rerender" in sys.argv[1:]:
        return rerender_all()
    draft = load_json(WORK / "day_draft.json")
    if draft is None:
        print("[error] work/day_draft.json がありません。collect.py と prepare.py を先に実行してください。", file=sys.stderr)
        return 1
    flash = draft.get("mode") == "today"
    needs_summary = (any(e.get("summary") is None for e in draft["entries"]) or E.pending_groups(draft)
                     or draft.get("_needs_overview") or E.news_pending(draft))
    summaries = load_json(WORK / "summaries.json") if needs_summary else None
    doc, problems = finalize_day(draft, summaries, flash=flash)
    write_problems(doc["date"] + ("（速報）" if flash else ""), problems)
    if not flash:
        clear_flash(doc["date"])
    render_site()
    return 0


if __name__ == "__main__":
    sys.exit(main())
