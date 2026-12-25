#!/usr/bin/env python3
"""過去の日の優先度を、保存済みの情報（data/*.json）だけで今の基準に決め直す（手元で実行する）。

  python3 scripts/rerate.py            # 以前の基準で決めた日（priority_rule が今の版でない日）を決め直す
  python3 scripts/rerate.py --check    # 書き込まず、件数の変化だけを表示する

- 情報の取得も Claude の実行もしない。項目・要約・ニュース・注意喚起はそのまま残る（rebuild.py との違い）
- 続報（KEV・SSVC・EPSS）による引き上げは、決め直した優先度をもとに付け直す
- 終わったら、日次レポート・ホーム・月別アーカイブ・検索用データも作り直す
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import entries as E  # noqa: E402
import epss as P  # noqa: E402
import render as R  # noqa: E402


def all_entries(doc: dict) -> list[dict]:
    return (doc.get("entries") or []) + (doc.get("overflow_entries") or [])


def rerate(docs: dict[str, dict]) -> set[str]:
    """docs（日付 → その日のデータ）の優先度を決め直す。書き換えた日付を返す。

    続報の書き足し（updates）は、決め直した項目の分だけを、後の日の followups から古い順に作り直す。
    """
    targets = {d for d, doc in docs.items() if doc.get("priority_rule") != E.PRIORITY_RULE}
    changed = set(targets)
    before = {}
    for d in targets:
        docs[d]["priority_rule"] = E.PRIORITY_RULE
        for e in all_entries(docs[d]):
            E.set_priority(e)
            before[d, e["key"]] = {(u["date"], u["kind"], u["cve"]) for u in e.pop("updates", [])}
    for day in sorted(docs):
        for f in docs[day].get("followups") or []:
            it, o = f["item"], f["original"]
            if it["source"] not in E.UPDATE_KINDS or o["date"] not in targets or o["date"] >= day:
                continue
            target = docs[o["date"]]
            entry = next((e for e in all_entries(target) if e["key"] == o["key"]), None)
            if entry is None:
                continue
            if it["source"] != "kev":  # KEV の続報は、優先度の変化を項目に持たない
                ex, now = it["extra"], E.current_priority(target, entry)
                to = (P.level_priority(ex["level"]) if it["source"] == "epss"
                      else E.rate(entry["sources"] + [{"source": "ssvc", "extra": {"ssvc": ex["ssvc"]}}]))
                ex["priority_from"], ex["priority_to"] = now, E.higher(now, to)
                changed.add(day)
            ident = (day, it["source"], o["cve"])
            if ident not in {(u["date"], u["kind"], u["cve"]) for u in entry.get("updates") or []}:
                entry.setdefault("updates", []).append(E.followup_update(docs[day], f, target, entry))
    for (d, key), old in before.items():  # 続報の書き足しは、増えることはあっても減らない
        entry = next(e for e in all_entries(docs[d]) if e["key"] == key)
        lost = old - {(u["date"], u["kind"], u["cve"]) for u in entry.get("updates") or []}
        if lost:
            raise RuntimeError(f"{d} の {key} の続報の書き足しを作り直せません: {sorted(lost)}")
    for d in changed:
        E.finalize_doc(docs[d])
    return changed


def counts(docs: dict[str, dict]) -> str:
    c = Counter(e["summary"]["priority"] for doc in docs.values() for e in doc["entries"] if e.get("summary"))
    return "・".join(f"{p} {c[p]}" for p in E.PRIORITY_ORDER)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="書き込まずに、件数の変化だけを表示する")
    args = ap.parse_args()
    docs = {}
    for path in sorted(R.DATA.glob("*.json")):
        doc = R.load_json(path)
        if doc and doc.get("version") == E.VERSION:
            docs[path.stem] = doc
    before = counts(docs)
    changed = rerate(docs)
    print(f"[info] {len(changed)}日分の優先度を決め直しました\n  前: {before}\n  後: {counts(docs)}")
    if args.check or not changed:
        return 0
    for d in sorted(changed):
        (R.DATA / f"{d}.json").write_text(json.dumps(docs[d], ensure_ascii=False, indent=2), encoding="utf-8")
    return R.rerender_all()


if __name__ == "__main__":
    sys.exit(main())
