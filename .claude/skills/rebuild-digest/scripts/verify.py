#!/usr/bin/env python3
"""過去のまとめの作り直しの前後を比べ、消えたもの・抜けたものがないかを確かめる（読み取りだけ。通信しない）。

  python3 verify.py --before <作り直す前のリポジトリ> --after <作り直した後のリポジトリ> --from 2026-11-01 --to 2026-11-30
  python3 verify.py … --no-summaries   # --no-claude で試したとき（要約の抜けを数えない）

終了コード: 0 = 問題なし、1 = 問題あり（[NG] の行）
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

SHOW = 10  # 例として出す件数


def load(root: Path) -> dict[str, dict]:
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted((root / "data").glob("*.json"))}


def entries(doc: dict) -> list[dict]:
    return (doc.get("entries") or []) + (doc.get("overflow_entries") or [])


def item_days(docs: dict[str, dict]) -> dict[tuple[str, str], list[str]]:
    """(情報源, ID) → 載っている日。EPSS・SSVC の続報は、作り直すと変わるので除く。"""
    out: dict[tuple[str, str], list[str]] = {}
    for day, doc in docs.items():
        for i in (doc.get("items") or []) + (doc.get("overflow_items") or []):
            days = out.setdefault((i["source"], i["id"]), [])
            if i["source"] not in ("epss", "ssvc") and day not in days:
                days.append(day)
    return {k: v for k, v in out.items() if v}


def updates(docs: dict[str, dict]) -> set[tuple[str, str, str]]:
    """後日の続報（KEV・SSVC・EPSS）の書き足し（元の日, CVE, 続報の日）。"""
    return {(day, u["cve"], u["date"]) for day, doc in docs.items() for e in entries(doc) for u in e.get("updates") or []}


def summarized(docs: dict[str, dict]) -> set[str]:
    return {c for doc in docs.values() for e in doc.get("entries") or [] for c in e["cves"]}


def missing_summaries(docs: dict[str, dict]) -> list[str]:
    def generated(x: dict) -> bool:
        return bool((x.get("summary") or {}).get("generated"))
    return ([f'{d} {e["key"]}' for d, doc in docs.items() for e in doc.get("entries") or [] if not generated(e)]
            + [f"{d} {gid}" for d, doc in docs.items() for gid, g in (doc.get("groups") or {}).items() if not generated(g)])


def check_reports(root: Path) -> tuple[list[str], list[str]]:
    """(レポート内・レポート間のリンク切れ, 区分の表と本文の順が違う日)"""
    pages = {p.stem: p.read_text(encoding="utf-8") for p in sorted((root / "docs/reports").glob("????-??-??.md"))}
    ids = {d: set(re.findall(r'id="([^"]+)"', t)) | set(re.findall(r"\{:? ?#([^ }]+)", t)) for d, t in pages.items()}
    broken, order = [], []
    for d, t in pages.items():
        broken += [f"{d} #{a}" for a in re.findall(r"\]\(#([^)]+)\)", t) if a not in ids[d]]
        broken += [f"{d} → {x}#{a}" for x, a in re.findall(r"\]\((\d{4}-\d\d-\d\d)\.html#([^)]+)\)", t)
                   if a not in ids.get(x, ())]
        table = re.search(r"^\| 区分 \|.*?(?=^<h2|\Z)", t, re.M | re.S)
        if table and re.findall(r"\]\(#([a-z]+)\)", table[0]) != re.findall(r'<h2 id="([a-z]+)"', t):
            order.append(d)
    return broken, order


def verify(before: Path, after: Path, start: str, end: str, summaries: bool = True) -> tuple[list[str], list[str]]:
    """(問題, 情報) を返す。"""
    a, b = load(before), load(after)

    def period(docs):
        return {d: doc for d, doc in docs.items() if start <= d <= end}
    problems, infos = [], []

    def ng(label: str, found: list) -> None:
        if found:
            problems.append(f"{label}: {len(found)}件 " + "、".join(map(str, found[:SHOW])) + (" ほか" if len(found) > SHOW else ""))

    ia, ib = item_days(a), item_days(b)
    lost = [k for k in ia if k not in ib]
    if lost:
        by = Counter((ia[k][0], k[0]) for k in lost)
        ng("消える項目", [f"{d} {src} {n}件" for (d, src), n in sorted(by.items())])
        problems[-1] = problems[-1].replace(f"{len(by)}件", f"計{len(lost)}件", 1)
    ng("ニュースが減る日", [f'{d} {len(a[d].get("news") or [])}→{len((b.get(d) or {}).get("news") or [])}' for d in period(a)
                    if len((b.get(d) or {}).get("news") or []) < len(a[d].get("news") or [])])
    ng("2日に重複する項目", [f"{k[1]}（{'・'.join(v)}）" for k, v in ib.items() if len(v) > 1 and len(ia.get(k, [])) < 2])
    ng("消える続報の書き足し", sorted(updates(a) - updates(b)))
    ng("期間外で変わる日", [d for d in sorted(a.keys() | b.keys()) if not start <= d <= end and a.get(d) != b.get(d)])
    if summaries:
        ng("要約の抜け", missing_summaries(period(b)))
    broken, order = check_reports(after)
    ng("リンク切れ", broken)
    ng("区分の表と本文の順が違う日", order)

    pa, pb = period(a), period(b)
    infos.append(f"全期間の項目: {len(ia)} → {len(ib)}")
    infos.append(f"期間内の項目: {len(item_days(pa))} → {len(item_days(pb))}（日が移る項目 "
                 f"{sum(k in ib and ib[k] != v for k, v in ia.items())}件）")
    infos.append(f"期間内の要約する項目: {sum(len(d['entries']) for d in pa.values())} → {sum(len(d['entries']) for d in pb.values())}")
    infos.append(f"「要約なし」に変わる CVE: {len(summarized(pa) - summarized(b))}件 ／ 新しく要約が付く CVE: {len(summarized(pb) - summarized(a))}件")
    errs = [f"{d}: {e}" for d, doc in pb.items() for e in doc.get("errors") or []]
    if errs:
        infos.append("取得エラー: " + "、".join(errs[:SHOW]))
    return problems, infos


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--before", type=Path, required=True)
    ap.add_argument("--after", type=Path, required=True)
    ap.add_argument("--from", dest="start", required=True)
    ap.add_argument("--to", dest="end", required=True)
    ap.add_argument("--no-summaries", action="store_true", help="要約の抜けを確かめない")
    args = ap.parse_args()
    for root in (args.before, args.after):
        if not any((root / "data").glob("*.json")):
            ap.error(f"{root}/data にデータがありません")
    problems, infos = verify(args.before, args.after, args.start, args.end, not args.no_summaries)
    for i in infos:
        print(f"[情報] {i}")
    for p in problems:
        print(f"[NG] {p}")
    print("問題は見つかりませんでした" if not problems else f"問題が {len(problems)}種類あります")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
