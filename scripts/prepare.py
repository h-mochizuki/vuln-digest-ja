#!/usr/bin/env python3
"""work/new_items.json（collect.py）を CVE ごとの項目にまとめ、Claude に渡す work/new_entries.json を作る。

- その日の分は毎回はじめから作る（構成・続報は作り直す）。同じ入力なら、何度実行しても同じ結果になる
- 要約は、以前に作った同じ日のまとめ（data/その日.json、速報の state/today.json）から引き継ぐ。
  key と情報源の ID の集まりが同じ entry だけを引き継ぎ、それ以外を Claude に要約させる
- 前の日に載せた CVE だけからなるものは「続報」にする（要約しない）
- 以前に載せた項目の EPSS が上の段階に上がったものも「続報」にする（work/epss_scores.csv.gz を使う）
- 以前に載せた項目の SSVC に PoC 公開・悪用確認などが後から付いたものも「続報」にする（collect.py の ssvc_watch を使う）
- 国内の注意喚起（JPCERT/CC・IPA）は、関連する項目へのリンクを付けて doc["alerts"] に入れる
- セキュリティ全般のインシデント・ニュースは doc["news"] に入れる（見出し・URL・出典・公開日だけ）。
  記事の集まりが以前と同じなら要約を引き継ぎ、そうでなければ見出しと RSS の抜粋を Claude に渡して、その日の分をまとめ直させる
- 要約する項目は max_entries_per_day 件まで。超えた分は要約なしで一覧に載せる
  （KEV 掲載・critical を含む項目は上限に関係なく要約する。同じ製品の項目はまとめて1件と数える）

出力:
  work/day_draft.json   … その日の data（要約前）。render.py が要約を入れて保存する
  work/new_entries.json … Claude に要約させる項目（entries・groups・news）と、要約済みの項目（known。overview 用）
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import entries as E  # noqa: E402
import epss as P  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "work"
DATA = ROOT / "data"
TODAY_PATH = ROOT / "state" / "today.json"
CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
SSVC_WATCH_DAYS = int((CONFIG.get("vulnrichment") or {}).get("watch_days", 0))


def load_doc(path: Path, date: str) -> dict | None:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return doc if doc.get("version") == E.VERSION and doc.get("date") == date else None


def prepare(new: dict, data_dir: Path, work_dir: Path, max_entries: int,
            max_total: int | None = None, today_path: Path = TODAY_PATH) -> tuple[dict, list[dict]]:
    date, mode = new["date"], new.get("mode", "daily")
    olds = [d for d in (load_doc(data_dir / f"{date}.json", date), load_doc(today_path, date)) if d]
    reported = E.reported_index(data_dir, date)
    doc, _ = E.build_day(date, new["items"], None, reported, max_entries, max_total, CONFIG.get("grouping"))
    n_alerts = E.add_alerts(doc, new.get("alerts") or [], reported)
    if n_alerts:
        print(f"[info] 国内の注意喚起: {n_alerts}件")
    n_news = E.add_news(doc, new.get("news") or [])
    if n_news:
        print(f"[info] インシデント・ニュース: {n_news}件")
    epss_path = work_dir / "epss_scores.csv.gz"
    if P.ENABLED and epss_path.exists():
        n = E.add_epss_followups(doc, data_dir, P.load(epss_path))
        print(f"[info] EPSS の続報: {n}件")
    if "ssvc_watch" in new:
        tracked = E.ssvc_tracking(data_dir, date, SSVC_WATCH_DAYS)
        print(f'[info] SSVC の続報: {E.add_ssvc_followups(doc, tracked, new["ssvc_watch"])}件')
    n_e, n_g, kept_overview = E.reuse_summaries(doc, olds)
    for e in doc["entries"]:  # 引き継いだ要約の優先度も、今の情報源で決め直す
        E.set_priority(e)
    if olds:
        print(f"[info] 以前の要約を引き継ぎました: 項目 {n_e}件・グループ {n_g}件"
              + ("・全体のまとめ" if kept_overview else ""))
    if E.reuse_news(doc, olds):
        print("[info] インシデント・ニュースの要約を引き継ぎました")
    to_summarize = [e for e in doc["entries"] if e.get("summary") is None]
    news = E.claude_news_input(doc, new.get("news") or []) if E.news_pending(doc) else []
    groups = E.pending_groups(doc)
    doc["mode"] = mode
    doc["_needs_overview"] = bool(doc["entries"]) and not kept_overview
    doc["errors"] = list(new.get("errors") or [])
    for k in ("jvn_gap", "jvn_year_feeds"):  # 欠けた JVN の項目を、後の日の実行で補うための記録
        if new.get(k):
            doc[k] = new[k]
    doc["_new_errors"] = list(new.get("errors") or [])  # 通知用。保存時に消す
    work_dir.mkdir(exist_ok=True)
    (work_dir / "day_draft.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    known = [{"key": e["key"], "cves": e["cves"], "title_ja": e["summary"].get("title_ja"),
              "priority": e["summary"].get("priority"), "group": e.get("group")}
             for e in doc["entries"] if e.get("summary") is not None]
    (work_dir / "new_entries.json").write_text(
        json.dumps({"date": date, "entries": E.claude_input(to_summarize), "groups": groups, "known": known,
                    "news": news}, ensure_ascii=False, indent=2),
        encoding="utf-8")
    return doc, to_summarize


def main() -> int:
    new = json.loads((WORK / "new_items.json").read_text(encoding="utf-8"))
    doc, to_summarize = prepare(new, DATA, WORK, CONFIG["max_entries_per_day"], CONFIG.get("max_summaries_per_day"))
    added_over = len(doc["overflow_entries"])
    print(f"[info] 要約する項目: {len(to_summarize)}件 ／ 続報: {len(doc['followups'])}件 ／ 要約なし（上限超過）: {added_over}件")
    # 要約する項目・グループがなくても、全体のまとめを書き直す・ニュースをまとめる必要があれば Claude を呼ぶ
    has_new = ("true" if to_summarize or E.pending_groups(doc) or doc["_needs_overview"] or E.news_pending(doc)
               else "false")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"has_new={has_new}\ncount={len(doc['entries'])}\ndate={doc['date']}\nmode={doc['mode']}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
