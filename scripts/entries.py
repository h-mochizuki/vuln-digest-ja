"""収集した項目（KEV / JVN / GHSA）を CVE ごとの「項目（entry）」にまとめる共通処理。

- その日の項目は CVE でまとめ、1つの CVE は1つの entry にする（情報源をまとめて載せる）
- 同じ日に既にある entry と CVE が重なれば、その entry に情報源を足す
- 前の日に既に載せた CVE だけからなる項目は「続報（followup）」にする（要約しない）
- 1日に要約する entry は max_entries 件まで。超えた分は overflow_entries（要約なし）にする
  （KEV 掲載・critical を含む entry は上限に関係なく要約する）

data/YYYY-MM-DD.json（version 2）の形:
  entries / followups / overflow_entries に加え、vuln-check-local 互換の items / overflow_items も持つ。
"""
from __future__ import annotations

import json
from pathlib import Path

VERSION = 2
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
PRIORITY_ORDER = {"緊急": 0, "高": 1, "中": 2, "低": 3}
SOURCE_ORDER = {"jvn": 0, "kev": 1, "ghsa": 2}  # タイトルなどに使う情報源の優先順（日本語の JVN を先に）


def is_kev(item: dict) -> bool:
    return item["source"] == "kev" or bool((item.get("extra") or {}).get("kev"))


def item_rank(item: dict) -> tuple:
    """上限で切るときの優先順。KEV 掲載 → JPCERT/CC 調整分 → 深刻度 → CVSS。"""
    return (not is_kev(item), not (item.get("extra") or {}).get("jpcert"),
            SEVERITY_ORDER.get(item.get("severity"), 4), -(item.get("cvss") or 0))


def must_summarize(entry: dict) -> bool:
    """上限に関係なく要約する entry（KEV 掲載、または critical の情報源を含む）。"""
    return any(is_kev(s) or s.get("severity") == "critical" for s in entry["sources"])


def default_priority(item: dict) -> str:
    prio = {"critical": "緊急", "high": "高", "medium": "中"}.get(item.get("severity"), "低")
    if is_kev(item):
        return "緊急" if prio == "緊急" else "高"  # 悪用確認済みは高以上
    return prio


def entry_default_priority(entry: dict) -> str:
    return min((default_priority(s) for s in entry["sources"]), key=PRIORITY_ORDER.get)


def enforce_priority(entry: dict) -> None:
    """KEV を含む entry は、要約の優先度に関係なく「高」以上にする。"""
    s = entry.get("summary")
    if s and any(is_kev(x) for x in entry["sources"]) and PRIORITY_ORDER.get(s.get("priority"), 9) > PRIORITY_ORDER["高"]:
        s["priority"] = "高"


def group_items(items: list[dict]) -> list[list[dict]]:
    """CVE を共有する項目どうしをまとめる（CVE のない項目は単独）。"""
    parent = list(range(len(items)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    by_cve: dict[str, int] = {}
    for i, it in enumerate(items):
        for c in it.get("cves") or []:
            if c in by_cve:
                parent[find(i)] = find(by_cve[c])
            else:
                by_cve[c] = i
    groups: dict[int, list[dict]] = {}
    for i, it in enumerate(items):
        groups.setdefault(find(i), []).append(it)
    return list(groups.values())


def entry_cves(items: list[dict]) -> list[str]:
    return sorted({c for it in items for c in it.get("cves") or []})


def make_entry(items: list[dict], previous: list[dict]) -> dict:
    cves = entry_cves(items)
    old = {p["cve"] for p in previous}
    new_cves = [c for c in cves if c not in old]  # 以前に載せた CVE を含む場合は、新しい CVE を名前にする
    return {
        "key": (new_cves or cves)[0] if cves else items[0]["id"],
        "cves": cves,
        "sources": sorted(items, key=lambda x: (SOURCE_ORDER.get(x["source"], 9), x["id"])),
        "summary": None,
        "previous": previous,  # 一部の CVE が以前に載っている場合の参照 [{date, key, cve}]
    }


def entry_rank(entry: dict) -> tuple:
    return min(item_rank(s) for s in entry["sources"])


def reported_index(data_dir: Path, before: str) -> dict[str, dict]:
    """before より前の日のデータから、CVE → 最初に載せた {date, key} を作る。"""
    index: dict[str, dict] = {}
    for path in sorted(data_dir.glob("*.json")):
        if path.stem >= before:
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        add_to_index(index, doc)
    return index


def add_to_index(index: dict[str, dict], doc: dict) -> None:
    for e in (doc.get("entries") or []) + (doc.get("overflow_entries") or []):
        for c in e.get("cves") or []:
            index.setdefault(c, {"date": doc["date"], "key": e["key"]})


def empty_doc(date: str) -> dict:
    return {"version": VERSION, "date": date, "overview": None, "entries": [], "followups": [],
            "overflow_entries": [], "errors": []}


def build_day(date: str, new_items: list[dict], prev_doc: dict | None, reported: dict[str, dict],
              max_entries: int) -> tuple[dict, list[dict]]:
    """その日の doc に新しい項目を組み込み、(doc, 今回要約する entry の一覧) を返す。"""
    doc = prev_doc if prev_doc and prev_doc.get("version") == VERSION else empty_doc(date)
    present = {s["id"] for e in doc["entries"] + doc["overflow_entries"] for s in e["sources"]}
    present |= {f["item"]["id"] for f in doc["followups"]}
    today: dict[str, dict] = {}
    for e in doc["entries"] + doc["overflow_entries"]:
        for c in e["cves"]:
            today[c] = e

    # 1件ずつ判定してから、残りを CVE でまとめる（新しい CVE を含む項目に、続報が巻き込まれないようにする）
    rest: list[dict] = []
    for it in (i for i in new_items if i["id"] not in present):
        cves = sorted(set(it.get("cves") or []))
        hit = next((today[c] for c in cves if c in today), None)
        if hit is not None:  # 同じ日に既に載せた CVE: その entry に情報源を足す
            hit["sources"] = sorted(hit["sources"] + [it], key=lambda x: (SOURCE_ORDER.get(x["source"], 9), x["id"]))
            hit["cves"] = sorted(set(hit["cves"]) | set(cves))
            for c in cves:
                today[c] = hit
            enforce_priority(hit)
        elif cves and all(c in reported for c in cves):  # 前の日に載せた CVE だけ: 続報
            doc["followups"].append({"item": it, "original": {**reported[cves[0]], "cve": cves[0]}})
        else:
            rest.append(it)

    fresh: list[dict] = []
    for group in group_items(rest):
        cves = entry_cves(group)
        previous = [{**reported[c], "cve": c} for c in cves if c in reported]
        fresh.append(make_entry(group, previous))

    fresh.sort(key=entry_rank)
    must = [e for e in fresh if must_summarize(e)]
    others = [e for e in fresh if not must_summarize(e)]
    room = max(0, max_entries - len(doc["entries"]) - len(must))
    to_summarize, overflow = must + others[:room], others[room:]
    doc["entries"] += to_summarize
    doc["overflow_entries"] += overflow
    return doc, to_summarize


def fallback_summary(entry: dict) -> dict:
    """要約がないときの表示用（JVN の日本語を優先）。"""
    first = entry["sources"][0]
    extra = first.get("extra") or {}
    return {
        "title_ja": first["title"],
        "summary_ja": first.get("description") or "",
        "affected_ja": ", ".join(p for s in entry["sources"] for p in s.get("products") or []) or "不明",
        "action_ja": extra.get("required_action") or "ベンダー情報を確認してください。",
        "priority": entry_default_priority(entry),
        "generated": False,
    }


def apply_summaries(entries: list[dict], summaries: dict | None) -> list[str]:
    """要約を entry に入れる。要約が得られなかった entry の key を返す。"""
    smap = (summaries or {}).get("entries") or {}
    missing = []
    for e in entries:
        s = smap.get(e["key"])
        fb = fallback_summary(e)
        if s:
            e["summary"] = {k: s.get(k) or fb[k] for k in ("title_ja", "summary_ja", "affected_ja", "action_ja")}
            e["summary"]["priority"] = s.get("priority") if s.get("priority") in PRIORITY_ORDER else fb["priority"]
            e["summary"]["generated"] = True
        else:
            e["summary"] = fb
            missing.append(e["key"])
        enforce_priority(e)
    return missing


def claude_input(entries: list[dict]) -> list[dict]:
    """Claude に渡す形（説明文などに絞る）。"""
    keep = ("id", "source", "title", "description", "severity", "cvss", "cves", "products", "published", "url", "extra")
    return [{"key": e["key"], "cves": e["cves"], "sources": [{k: s.get(k) for k in keep} for s in e["sources"]]}
            for e in entries]


def finalize_doc(doc: dict) -> dict:
    """保存用に、vuln-check-local 互換の items / overflow_items を付ける。"""
    items = []
    for e in doc["entries"]:
        for s in e["sources"]:
            items.append({**s, "summary": e["summary"], "_entry": e["key"]})
    for f in doc["followups"]:
        it = f["item"]
        items.append({**it, "summary": {"priority": default_priority(it), "title_ja": it["title"]}, "_followup": f["original"]})
    overflow_items = [{**s, "_entry": e["key"]} for e in doc["overflow_entries"] for s in e["sources"]]
    doc["items"] = items
    doc["overflow_items"] = overflow_items
    return doc
