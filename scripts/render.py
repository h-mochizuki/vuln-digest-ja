#!/usr/bin/env python3
"""work/new_items.json と work/summaries.json から GitHub Pages 用の Markdown を生成する。

出力:
  data/YYYY-MM-DD.json     … 収集データ＋要約（今後の影響確認で使う）
  docs/reports/YYYY-MM-DD.md … 日次レポート
  docs/index.md            … ホーム（直近30日の一覧と月別アーカイブへのリンク）
  docs/archive/YYYY-MM.md  … 月別アーカイブ
最後に work/seen.next.json を state/seen.json に反映する。
"""
from __future__ import annotations

import html
import json
import shutil
import sys
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "work"
DATA = ROOT / "data"
DOCS = ROOT / "docs"
REPORTS = DOCS / "reports"
ARCHIVE = DOCS / "archive"
# ホームに表示する日数（それより前は月別アーカイブから辿る）
INDEX_RECENT_DAYS = 30

SOURCE_LABEL = {"kev": "CISA KEV（悪用確認済み）", "jvn": "JVN iPedia", "ghsa": "GitHub Advisory"}
SOURCE_SHORT = {"kev": "KEV", "jvn": "JVN", "ghsa": "GHSA"}
PRIORITY_ORDER = {"緊急": 0, "高": 1, "中": 2, "低": 3}
PRIORITY_BADGE = {"緊急": "🔴 緊急", "高": "🟠 高", "中": "🟡 中", "低": "⚪ 低"}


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


def default_priority(item: dict) -> str:
    if item["source"] == "kev":
        return "高"
    return {"critical": "緊急", "high": "高", "medium": "中"}.get(item.get("severity"), "低")


def merge(new: dict, summaries: dict | None) -> list[dict]:
    smap = (summaries or {}).get("items", {}) or {}
    merged = []
    for it in new["items"]:
        s = smap.get(it["id"]) or {}
        prio = s.get("priority") if s.get("priority") in PRIORITY_ORDER else default_priority(it)
        merged.append({**it, "summary": {
            "title_ja": s.get("title_ja") or it["title"],
            "summary_ja": s.get("summary_ja") or it["description"],
            "affected_ja": s.get("affected_ja") or (", ".join(it["products"]) or "不明"),
            "action_ja": s.get("action_ja") or (it.get("extra", {}).get("required_action") or "ベンダー情報を確認してください。"),
            "priority": prio,
            "generated": bool(s),
        }})
    merged.sort(key=lambda x: (PRIORITY_ORDER[x["summary"]["priority"]], -(x.get("cvss") or 0)))
    return merged


def render_report(date: str, items: list[dict], overview: str | None, new: dict) -> str:
    counts = {k: sum(1 for i in items if i["source"] == k) for k in SOURCE_LABEL}
    lines = [
        "---",
        "layout: default",
        f'title: "脆弱性情報まとめ {date}"',
        "---",
        "",
        f"# 脆弱性情報まとめ {date}",
        "",
        f"[← ホームに戻る](../) ／ [{month_label(date[:7])}の一覧](../archive/{date[:7]}.html)",
        "",
        "| 情報源 | 新着件数 |",
        "|---|---|",
    ]
    for k, label in SOURCE_LABEL.items():
        extra = f"（ほか{new['overflow'][k]}件は上限超過のため省略）" if k in new.get("overflow", {}) else ""
        lines.append(f"| {label} | {counts[k]}{extra} |")
    lines.append("")

    if new.get("errors"):
        lines += ["> ⚠️ 取得に失敗した情報源があります: " + esc("; ".join(new["errors"])), ""]
    if not all(i["summary"]["generated"] for i in items):
        lines += ["> ℹ️ 一部の項目は日本語要約を生成できなかったため、原文を表示しています。", ""]

    if overview:
        lines += ["## 今日のポイント", "", esc(overview), ""]

    lines += ["## 一覧", "", "| 優先度 | ID | 概要 | 情報源 |", "|---|---|---|---|"]
    for i in items:
        s = i["summary"]
        anchor = i["id"].lower()
        lines.append(f'| {PRIORITY_BADGE[s["priority"]]} | [{esc(i["id"])}](#{anchor}) | {esc(s["title_ja"])} | {SOURCE_SHORT[i["source"]]} |')
    lines.append("")

    by_cve: dict[str, list[dict]] = {}
    for i in items:
        for c in i.get("cves", []):
            by_cve.setdefault(c, []).append(i)

    lines += ["## 詳細", ""]
    for i in items:
        related = {r["id"]: r for c in i.get("cves", []) for r in by_cve.get(c, []) if r["id"] != i["id"]}
        s = i["summary"]
        meta = [SOURCE_LABEL[i["source"]]]
        if i.get("cvss"):
            meta.append(f'CVSS {i["cvss"]}')
        if i.get("cves"):
            meta.append(", ".join(i["cves"]))
        lines += [
            f'<h3 id="{esc(i["id"].lower())}">{PRIORITY_BADGE[s["priority"]]} {esc(s["title_ja"])}</h3>',
            "",
            f'- **ID**: [{esc(i["id"])}]({i["url"]}) ／ {esc(" ／ ".join(meta))}',
            f'- **概要**: {esc(s["summary_ja"])}',
            f'- **影響範囲**: {esc(s["affected_ja"])}',
            f'- **対応**: {esc(s["action_ja"])}',
        ]
        ex = i.get("extra", {})
        if i["source"] == "kev":
            lines.append(f'- **CISA 対応期限**: {esc(ex.get("due_date"))} ／ ランサムウェアでの悪用: {esc(ex.get("ransomware"))}')
        if related:
            links = ", ".join(f'[{esc(r["id"])}](#{r["id"].lower()})（{SOURCE_SHORT[r["source"]]}）' for r in related.values())
            lines.append(f"- **関連（同一CVE）**: {links}")
        lines.append("")
    return "\n".join(lines) + "\n"


def load_summaries_by_day() -> list[dict]:
    """data/*.json から日ごとの件数を集計する（新しい日付順）。"""
    days = []
    for path in sorted(DATA.glob("*.json"), reverse=True):
        doc = load_json(path) or {}
        items = doc.get("items", [])
        days.append({
            "date": path.stem,
            "total": len(items),
            "errors": len(doc.get("errors") or []),
            "urgent": sum(1 for i in items if i["summary"]["priority"] == "緊急"),
            "high": sum(1 for i in items if i["summary"]["priority"] == "高"),
        })
    return days


def day_table(days: list[dict], prefix: str) -> list[str]:
    lines = ["| 日付 | 件数 | 🔴 緊急 | 🟠 高 |", "|---|---|---|---|"]
    for d in days:
        if d["total"]:
            date_cell = f'[{d["date"]}]({prefix}reports/{d["date"]}.html)'
            total = str(d["total"])
        else:  # 0件の日はレポートを作らないので、リンクなしで行だけ出す
            date_cell = d["date"]
            total = "0" + ("（⚠️ 一部の情報源を取得できず）" if d["errors"] else "")
        lines.append(f'| {date_cell} | {total} | {d["urgent"]} | {d["high"]} |')
    return lines


def front_matter(title: str) -> list[str]:
    return ["---", "layout: default", f'title: "{title}"', "---", ""]


def render_index(days: list[dict], months: dict[str, list[dict]]) -> str:
    """ホーム: 直近 INDEX_RECENT_DAYS 日分の一覧と、月別アーカイブへのリンク。"""
    if days:
        latest = date.fromisoformat(days[0]["date"])
        cutoff = (latest - timedelta(days=INDEX_RECENT_DAYS - 1)).isoformat()
        recent = [d for d in days if d["date"] >= cutoff]
    else:
        recent = []
    lines = front_matter("脆弱性情報 日次まとめ") + [
        "# 脆弱性情報 日次まとめ",
        "",
        "CISA KEV・JVN iPedia・GitHub Advisory の新着情報を毎日自動で収集し、日本語で要約しています。",
        "",
        f"## 直近{INDEX_RECENT_DAYS}日",
        "",
        *day_table(recent, ""),
        "",
        "## 月別アーカイブ",
        "",
        "| 月 | 日数 | 件数 | 🔴 緊急 | 🟠 高 |",
        "|---|---|---|---|---|",
    ]
    for ym, ds in months.items():
        lines.append(f"| [{month_label(ym)}](archive/{ym}.html) | {len(ds)} | {sum(d['total'] for d in ds)} | "
                     f"{sum(d['urgent'] for d in ds)} | {sum(d['high'] for d in ds)} |")
    return "\n".join(lines) + "\n"


def month_label(ym: str) -> str:
    y, m = ym.split("-")
    return f"{y}年{int(m)}月"


def render_month(ym: str, days: list[dict]) -> str:
    lines = front_matter(f"脆弱性情報 {month_label(ym)}") + [
        f"# 脆弱性情報 {month_label(ym)}",
        "",
        "[← ホームに戻る](../)",
        "",
        *day_table(days, "../"),
    ]
    return "\n".join(lines) + "\n"


def render_site() -> None:
    """ホームと月別アーカイブを data/*.json から作り直す。"""
    days = load_summaries_by_day()
    for d in days:
        stale = REPORTS / f'{d["date"]}.md'
        if d["total"] == 0 and stale.exists():
            stale.unlink()
            print(f"[info] 0件の日のレポートを削除: {stale.relative_to(ROOT)}")
    months: dict[str, list[dict]] = {}
    for d in days:
        months.setdefault(d["date"][:7], []).append(d)
    ARCHIVE.mkdir(parents=True, exist_ok=True)
    for ym, ds in months.items():
        (ARCHIVE / f"{ym}.md").write_text(render_month(ym, ds), encoding="utf-8")
    (DOCS / "index.md").write_text(render_index(days, months), encoding="utf-8")


def main() -> int:
    new = load_json(WORK / "new_items.json")
    if new is None:
        print("[error] work/new_items.json がありません。collect.py を先に実行してください。", file=sys.stderr)
        return 1

    date = new["date"]
    prev_path = DATA / f"{date}.json"
    prev = load_json(prev_path) if prev_path.exists() else None

    if not new["items"] and prev is not None:
        # 同じ日に既にレポートがある（先の実行で新着があった、または0件で作成済み）ので残す
        print(f"[info] 新着なし。{date} のレポートは既にあるため変更しません。")
    else:
        summaries = load_json(WORK / "summaries.json") if new["items"] else None
        items = merge(new, summaries)
        overview = (summaries or {}).get("overview")
        errors = list(new.get("errors", []))
        if prev:
            # 同日に複数回実行した場合は既存分とマージする
            ids = {i["id"] for i in items}
            items += [i for i in prev.get("items", []) if i["id"] not in ids]
            items.sort(key=lambda x: (PRIORITY_ORDER[x["summary"]["priority"]], -(x.get("cvss") or 0)))
            if prev.get("overview") and overview:
                overview = prev["overview"] + "\n\n（追加分）" + overview
            else:
                overview = prev.get("overview") or overview  # 今回の要約に失敗しても前回のまとめを残す
        DATA.mkdir(exist_ok=True)
        REPORTS.mkdir(parents=True, exist_ok=True)
        prev_path.write_text(json.dumps({
            "date": date,
            "overview": overview,
            "items": items,
            "overflow": new.get("overflow", {}),
            "errors": errors,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        if items:
            (REPORTS / f"{date}.md").write_text(render_report(date, items, overview, new), encoding="utf-8")
            print(f"[info] report: docs/reports/{date}.md ({len(items)} items)")
        else:
            print(f"[info] 新着なし。{date} はレポートを作らず、一覧に0件の行だけを出します。")

    render_site()
    shutil.copyfile(WORK / "seen.next.json", ROOT / "state" / "seen.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
