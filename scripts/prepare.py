#!/usr/bin/env python3
"""work/new_items.json を CVE ごとの項目にまとめ、Claude に渡す work/new_entries.json を作る。

- 同じ日に既にある項目と CVE が重なれば、その項目に情報源を足す
- 前の日に載せた CVE だけからなるものは「続報」にする（要約しない）
- 以前に載せた項目の EPSS が上の段階に上がったものも「続報」にする（work/epss_scores.csv.gz を使う）
- 国内の注意喚起（JPCERT/CC・IPA）は、関連する項目へのリンクを付けて doc["alerts"] に入れる
- 要約する項目は max_entries_per_day 件まで。超えた分は要約なしで一覧に載せる
  （KEV 掲載・critical を含む項目は上限に関係なく要約する。同じ製品の項目はまとめて1件と数える）

出力:
  work/day_draft.json   … その日の data（要約前）。render.py が要約を入れて保存する
  work/new_entries.json … Claude に要約させる項目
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
CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))


def prepare(new: dict, data_dir: Path, work_dir: Path, max_entries: int,
            max_total: int | None = None) -> tuple[dict, list[dict]]:
    date = new["date"]
    prev_path = data_dir / f"{date}.json"
    prev = json.loads(prev_path.read_text(encoding="utf-8")) if prev_path.exists() else None
    if prev and prev.get("version") != E.VERSION:
        print(f"[warn] {prev_path.name} は古い形式のため、その日の既存分は引き継ぎません", file=sys.stderr)
        prev = None
    reported = E.reported_index(data_dir, date)
    doc, to_summarize = E.build_day(date, new["items"], prev, reported, max_entries, max_total,
                                    CONFIG.get("grouping"))
    n_alerts = E.add_alerts(doc, new.get("alerts") or [], reported)
    if n_alerts:
        print(f"[info] 国内の注意喚起: {n_alerts}件")
    epss_path = work_dir / "epss_scores.csv.gz"
    if P.ENABLED and epss_path.exists():
        n = E.add_epss_followups(doc, data_dir, P.load(epss_path))
        print(f"[info] EPSS の続報: {n}件")
    doc["errors"] = list(doc.get("errors") or []) + list(new.get("errors") or [])
    doc["_new_errors"] = list(new.get("errors") or [])  # 今回の実行で起きたもの（通知用。保存時に消す）
    work_dir.mkdir(exist_ok=True)
    (work_dir / "day_draft.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    (work_dir / "new_entries.json").write_text(
        json.dumps({"date": date, "entries": E.claude_input(to_summarize), "groups": E.pending_groups(doc)},
                   ensure_ascii=False, indent=2),
        encoding="utf-8")
    return doc, to_summarize


def main() -> int:
    new = json.loads((WORK / "new_items.json").read_text(encoding="utf-8"))
    doc, to_summarize = prepare(new, DATA, WORK, CONFIG["max_entries_per_day"], CONFIG.get("max_summaries_per_day"))
    added_over = len(doc["overflow_entries"])
    print(f"[info] 要約する項目: {len(to_summarize)}件 ／ 続報: {len(doc['followups'])}件 ／ 要約なし（上限超過）: {added_over}件")
    has_new = "true" if to_summarize else "false"
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"has_new={has_new}\ncount={len(to_summarize)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
