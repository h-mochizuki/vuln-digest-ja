"""収集した項目（KEV / JVN / GHSA）を CVE ごとの「項目（entry）」にまとめる共通処理。

- その日の項目は CVE でまとめ、1つの CVE は1つの entry にする（情報源をまとめて載せる）
- 同じ日に既にある entry と CVE が重なれば、その entry に情報源を足す
- 前の日に既に載せた CVE だけからなる項目は「続報（followup）」にする（要約しない）
- 1日に要約する entry は max_entries 件まで。超えた分は overflow_entries（要約なし）にする
  （KEV 掲載・critical・EPSS がしきい値以上の entry は上限に関係なく要約する）
- 同じ製品（主な情報源の製品の組み合わせが同じ）の entry が同じ回に2件以上あれば「グループ」にまとめ、
  上限では1件として数える。entry に group（グループの id）を付け、doc["groups"] に製品名と要約を持つ
- 同じベンダーの製品が同じ回に多く出た日（月例パッチなど）は、ベンダー単位で1つのグループにする
- 国内の注意喚起（JPCERT/CC・IPA）は doc["alerts"] に持ち、関連する CVE の項目へのリンクを付ける
- 優先度はスクリプトが決める（rate）。Claude の出力からは取らない
- 以前に載せた entry の EPSS が上の段階に上がったら「続報（source: epss）」、CISA の SSVC で PoC 公開・悪用確認などが
  後から付いたら「続報（source: ssvc）」にする。KEV への追加と合わせて、元の entry に updates を追記し、優先度を引き上げる
- セキュリティ全般のインシデント・ニュースは doc["news"] に持つ（CVE ごとの項目とは別。RSS の抜粋は保存しない）。
  Claude が選んで同じ話題をまとめた要約は doc["news_topics"] に持つ（要約がなければ None）

data/YYYY-MM-DD.json（version 2）の形:
  entries / followups / overflow_entries に加え、vuln-check-local 互換の items / overflow_items も持つ。
  news は後から足したキーなので、古い日のデータにはない（読むときは doc.get("news") を使う）。
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import date as Date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import epss as P  # noqa: E402

VERSION = 2
PRIORITY_RULE = 2  # 優先度の決め方の版（doc["priority_rule"]）。ない日は、以前の基準で決めたもの
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
PRIORITY_ORDER = {"緊急": 0, "高": 1, "中": 2, "低": 3}
SOURCE_ORDER = {"jvn": 0, "kev": 1, "ghsa": 2}  # タイトルなどに使う情報源の優先順（日本語の JVN を先に）


def is_kev(item: dict) -> bool:
    return item["source"] == "kev" or bool((item.get("extra") or {}).get("kev"))


def has_alert(item: dict) -> bool:
    """国内の注意喚起（JPCERT/CC・IPA）が出ているか。"""
    return bool((item.get("extra") or {}).get("alerts"))


def ssvc_exploitation(item: dict) -> str | None:
    """CISA の SSVC による悪用の状況（active / poc / none）。"""
    return ((item.get("extra") or {}).get("ssvc") or {}).get("exploitation")


SSVC_RANK = {"active": 0, "poc": 1}
UPDATE_KINDS = ("kev", "ssvc", "epss")  # 元の日の entry に書き足し、優先度を引き上げる続報


def item_epss(item: dict) -> dict | None:
    return (item.get("extra") or {}).get("epss")


def entry_epss(entry: dict) -> dict | None:
    """entry の EPSS（情報源の中で最も高いもの）。"""
    found = [e for e in (item_epss(s) for s in entry["sources"]) if e]
    return max(found, key=lambda e: e["score"]) if found else None


def epss_level(item: dict) -> int:
    e = item_epss(item)
    return P.level(e["score"]) if e else 0


def higher(a: str, b: str | None) -> str:
    """優先度の高いほう。"""
    return a if b is None or PRIORITY_ORDER[a] <= PRIORITY_ORDER[b] else b


def item_rank(item: dict) -> tuple:
    """上限で切るときの優先順。KEV 掲載 → 国内の注意喚起 → SSVC の悪用確認 → EPSS の段階 → PoC 公開
    → JPCERT/CC 調整分 → 深刻度 → CVSS → EPSS。"""
    e = item_epss(item)
    ex = ssvc_exploitation(item)
    return (not is_kev(item), not has_alert(item), ex != "active", -epss_level(item), ex != "poc",
            not (item.get("extra") or {}).get("jpcert"),
            SEVERITY_ORDER.get(item.get("severity"), 4), -(item.get("cvss") or 0), -(e["score"] if e else 0))


def is_critical(item: dict) -> bool:
    """CVSS 9.0 以上（スコアがなければ深刻度が critical）か。"""
    return (item.get("cvss") or 0) >= 9.0 or item.get("severity") == "critical"


def is_mass_exploitable(ssvc: dict | None) -> bool:
    """SSVC で「攻撃を自動化でき、影響が全面的」と評価されているか。"""
    return bool(ssvc) and ssvc.get("automatable") == "yes" and ssvc.get("technical_impact") == "total"


def item_ssvc(item: dict) -> dict | None:
    return (item.get("extra") or {}).get("ssvc")


def rate(sources: list[dict]) -> str:
    """優先度を決める（要約の有無によらず、ここだけで決める）。悪用の状況 → 攻撃のしやすさ → 深刻さの順に見る。

    - 緊急: KEV 掲載、SSVC で悪用確認、EPSS の段階（50% 以上）
    - 高: 国内の注意喚起、PoC 公開、EPSS の段階（10% 以上）、または認証・操作なしでネットワークから攻撃でき、
      かつ「CVSS 9.0 以上」か「自動化可能で影響が全面的」
    - 中: 上に当てはまらない CVSS 7.0 以上 ／ 低: それ以外
    """
    if any(is_kev(s) or ssvc_exploitation(s) == "active" for s in sources):
        return "緊急"
    prio = "中" if any(is_critical(s) or (s.get("cvss") or 0) >= 7.0 or s.get("severity") == "high"
                      for s in sources) else "低"
    for s in sources:
        prio = higher(prio, P.level_priority(epss_level(s)))
    remote = (attack_conditions({"sources": sources}) or {}).get("remote_unauth")
    if (any(has_alert(s) or ssvc_exploitation(s) == "poc" for s in sources)
            or (remote and any(is_critical(s) or is_mass_exploitable(item_ssvc(s)) for s in sources))):
        prio = higher("高", prio)
    return prio


def default_priority(item: dict) -> str:
    return rate([item])


def entry_default_priority(entry: dict) -> str:
    return rate(entry["sources"])


def legacy_priority(item: dict) -> str:
    """基準を変える前（priority_rule がないデータ）の優先度。過去の日の優先度を変えないために使う。"""
    prio = {"critical": "緊急", "high": "高", "medium": "中"}.get(item.get("severity"), "低")
    prio = higher(prio, P.level_priority(epss_level(item)))
    if is_kev(item) or has_alert(item) or ssvc_exploitation(item) == "active":
        prio = higher("高", prio)
    return prio


def base_priority(doc: dict, entry: dict) -> str:
    """載せた時点の優先度。要約があればその優先度、なければその日のデータの基準で決める。"""
    prio = (entry.get("summary") or {}).get("priority")
    if prio in PRIORITY_ORDER:
        return prio
    if doc.get("priority_rule") == PRIORITY_RULE:
        return entry_default_priority(entry)
    return min((legacy_priority(s) for s in entry["sources"]), key=PRIORITY_ORDER.get)


def set_priority(entry: dict) -> None:
    """要約の優先度を、今の情報源から決め直す。"""
    if entry.get("summary"):
        entry["summary"]["priority"] = entry_default_priority(entry)


def must_summarize(entry: dict) -> bool:
    """上限に関係なく要約する entry（CVSS 9.0 以上、または優先度が「高」以上になるもの）。"""
    return any(is_critical(s) for s in entry["sources"]) or entry_default_priority(entry) in ("緊急", "高")


# ---------------------------------------------------------------- 攻撃条件（CVSS ベクタ）

AV_LABEL = {"N": "ネットワーク経由", "A": "隣接ネットワークから", "L": "ローカル", "P": "物理アクセスが必要"}
PR_LABEL = {"N": "認証不要", "L": "低い権限が必要", "H": "高い権限が必要"}
UI_LABEL = {"N": "ユーザー操作不要", "R": "ユーザー操作が必要", "P": "ユーザー操作が必要", "A": "ユーザー操作が必要"}


def parse_vector(vector: str | None) -> dict[str, str]:
    """"CVSS:3.1/AV:N/AC:L/..." → {"AV": "N", "AC": "L", ...}。"""
    out = {}
    for part in (vector or "").split("/"):
        k, _, v = part.partition(":")
        if v and k != "CVSS":
            out[k] = v
    return out


def attack_conditions(entry: dict) -> dict | None:
    """entry の攻撃条件。情報源の順（JVN → KEV → GHSA）で最初に CVSS ベクタを持つものを使う。
    {vector, labels: [ネットワーク経由, 認証不要, ...], remote_unauth: 認証・操作なしでネットワークから攻撃できるか}"""
    for s in entry["sources"]:
        vector = (s.get("extra") or {}).get("cvss_vector")
        m = parse_vector(vector)
        if "AV" not in m:
            continue
        labels = [lab for key, table in (("AV", AV_LABEL), ("PR", PR_LABEL), ("UI", UI_LABEL))
                  if (lab := table.get(m.get(key, "")))]
        return {"vector": vector, "labels": labels,
                "remote_unauth": m.get("AV") == "N" and m.get("PR") == "N" and m.get("UI") == "N"}
    return None


def entry_cwes(entry: dict) -> list[str]:
    return list(dict.fromkeys(c for s in entry["sources"] for c in (s.get("extra") or {}).get("cwes") or []))


# ---------------------------------------------------------------- 同じ製品のグループ

def product_key(entry: dict) -> str | None:
    """グループ分けに使う製品のキー（主な情報源の製品の組み合わせ。大文字・小文字は区別しない）。"""
    prods = sorted({p.strip().lower() for p in entry["sources"][0].get("products") or [] if p.strip()})
    return "\n".join(prods) or None


def vendor_of(entry: dict) -> tuple[str, str] | None:
    """(比較用のキー, 表示名)。主な情報源のベンダーが1つのときだけ。"""
    vs = (entry["sources"][0].get("extra") or {}).get("vendors") or []
    return (vs[0].strip().lower(), vs[0].strip()) if len(vs) == 1 and vs[0].strip() else None


def product_label(entry: dict) -> str:
    prods = list(dict.fromkeys(entry["sources"][0].get("products") or []))
    return (prods[0] + (" ほか" if len(prods) > 1 else "")) if prods else "不明な製品"


VENDOR_PREFIX = "vendor:"


def assign_groups(doc: dict, fresh: list[dict], max_entries: int, max_total: int | None = None,
                  grouping: dict | None = None) -> tuple[list[dict], list[dict]]:
    """fresh（entry_rank 順）を製品ごとの単位に分け、上限の範囲で要約する entry を選ぶ。
    (要約する entry, 要約しない entry) を返す。

    - 同じ製品の entry は1つの単位にし、max_entries では1件として数える
    - 同じベンダーの製品が grouping.vendor_min_products 種類以上ある日（月例パッチなど）は、ベンダー単位にする
    - 1つの単位から要約するのは grouping.max_entries_per_group 件まで（残りは要約なし）
    - max_total は要約する entry（CVE）の総数の上限（Claude が一度に書く量を抑える）
    - 必ず要約する entry（must_summarize）は、どの上限にも関係なく要約する
    """
    grouping = grouping or {}
    vendor_min = grouping.get("vendor_min_products")
    per_group = grouping.get("max_entries_per_group")
    groups = doc.setdefault("groups", {})
    existing = {g["product_key"]: gid for gid, g in groups.items()}  # 今日すでにあるグループには加えるだけ

    vendor_products: dict[str, set] = {}
    for e in fresh:
        v, pk = vendor_of(e), product_key(e)
        if v and pk:
            vendor_products.setdefault(v[0], set()).add(pk)
    bulk = {v for v, pks in vendor_products.items() if vendor_min and len(pks) >= vendor_min}

    units: dict[str, list[dict]] = {}
    labels: dict[str, tuple[str, str]] = {}  # 単位のキー → (種類, 表示名)
    for e in fresh:
        v = vendor_of(e)
        if v and v[0] in bulk:
            k = VENDOR_PREFIX + v[0]
            labels.setdefault(k, ("vendor", f"{v[1]} の製品"))
        elif pk := product_key(e):
            k = pk
            labels.setdefault(k, ("product", product_label(e)))
        else:
            k = "\0" + e["key"]  # 製品が分からないものは単独
        units.setdefault(k, []).append(e)

    used = len({e.get("group") or e["key"] for e in doc["entries"]})
    must_new = sum(1 for k, u in units.items() if any(must_summarize(e) for e in u) and k not in existing)
    room = max(0, max_entries - used - must_new)
    total_room = (max_total - len(doc["entries"])) if max_total else None
    take, rest = [], []
    for k, u in units.items():
        joins = k in existing
        has_must = any(must_summarize(e) for e in u)
        if not (has_must or joins or room > 0):
            rest += u
            continue
        # 必ず要約するもの＋上限の範囲で残り（u は優先順）
        avail = per_group or len(u)
        if total_room is not None:
            avail = min(avail, total_room)
        chosen = []
        for e in u:
            if must_summarize(e):
                chosen.append(e)
            elif avail > 0:
                chosen.append(e)
                avail -= 1
        chosen_ids = {id(e) for e in chosen}
        rest += [e for e in u if id(e) not in chosen_ids]
        if not chosen:
            continue
        if not has_must and not joins:
            room -= 1
        if total_room is not None:
            total_room -= len(chosen)  # 必ず要約するものも総数には数える（それ自体は上限で落とさない）
        take += chosen
        if joins:
            for e in chosen:
                e["group"] = existing[k]
        elif len(chosen) >= 2:
            kind, label = labels[k]
            gid = "group-" + chosen[0]["key"].lower()
            groups[gid] = {"product_key": k, "kind": kind, "product": label, "summary": None}
            for e in chosen:
                e["group"] = gid
    return take, rest


def pending_groups(doc: dict) -> list[dict]:
    """要約がまだないグループ（Claude に渡す形）。"""
    members: dict[str, list[str]] = {}
    for e in doc["entries"]:
        if e.get("group"):
            members.setdefault(e["group"], []).append(e["key"])
    return [{"key": gid, "kind": g.get("kind", "product"), "product": g["product"], "entries": members.get(gid, [])}
            for gid, g in (doc.get("groups") or {}).items() if g.get("summary") is None]


def fallback_group_title(g: dict) -> str:
    if g.get("kind") == "vendor":
        return f'{g.get("product") or "同じベンダーの製品"}の脆弱性'
    return f'{g.get("product") or "同じ製品"} の複数の脆弱性'


def apply_group_summaries(doc: dict, summaries: dict | None) -> list[str]:
    """グループの要約を入れる。要約が得られなかったグループの id を返す。"""
    smap = (summaries or {}).get("groups") or {}
    missing = []
    for gid, g in (doc.get("groups") or {}).items():
        if g.get("summary") is not None:
            continue
        s = smap.get(gid) or {}
        fb = {"title_ja": fallback_group_title(g), "summary_ja": "", "action_ja": ""}
        g["summary"] = {k: s.get(k) or fb[k] for k in fb}
        g["summary"]["generated"] = bool(s)
        if not s:
            missing.append(gid)
    return missing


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


def known_ids(data_dir: Path, exclude: str) -> set[str]:
    """exclude 以外の日のデータに載っている ID（情報源・続報・国内の注意喚起・ニュース）。

    対象日より前の日付の項目を「遅れて出てきたもの」として拾うときに、すでに載せたものを除くために使う。
    """
    ids: set[str] = set()
    for path in sorted(data_dir.glob("*.json")):
        if path.stem == exclude:
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for e in (doc.get("entries") or []) + (doc.get("overflow_entries") or []):
            ids.update(s["id"] for s in e.get("sources") or [])
        ids.update(f["item"]["id"] for f in doc.get("followups") or [])
        ids.update(a["id"] for a in doc.get("alerts") or [] if a.get("id"))
        ids.update(n["id"] for n in doc.get("news") or [] if n.get("id"))
    return ids


def reuse_summaries(doc: dict, olds: list[dict]) -> tuple[int, int, bool]:
    """以前に作った同じ日のまとめ（olds。先にあるものを優先）から、要約を引き継ぐ。

    - entry: key が同じで、情報源の ID の集まりも同じもの（Claude が書いた要約だけ）
    - グループ: id と製品が同じで、含まれる entry の key の集まりも同じもの
    - 全体のまとめ（overview）: 引き継げなかった entry・グループが1つもなく、要約する entry の集まりも同じとき
    (引き継いだ entry の数, グループの数, overview を引き継いだか) を返す。
    """
    def members(d: dict) -> dict[str, set]:
        m: dict[str, set] = {}
        for e in d.get("entries") or []:
            if e.get("group"):
                m.setdefault(e["group"], set()).add(e["key"])
        return m

    n_e = n_g = 0
    for e in doc["entries"]:
        ids = {s["id"] for s in e["sources"]}
        for old in olds:
            o = next((x for x in old.get("entries") or [] if x["key"] == e["key"]), None)
            if o and {s["id"] for s in o["sources"]} == ids and (o.get("summary") or {}).get("generated"):
                e["summary"] = dict(o["summary"])
                n_e += 1
                break
    mine = members(doc)
    for gid, g in (doc.get("groups") or {}).items():
        for old in olds:
            og = (old.get("groups") or {}).get(gid)
            if (og and og.get("product_key") == g.get("product_key") and (og.get("summary") or {}).get("generated")
                    and members(old).get(gid) == mine.get(gid)):
                g["summary"] = dict(og["summary"])
                n_g += 1
                break
    all_done = all(e.get("summary") is not None for e in doc["entries"]) and \
        all(g.get("summary") is not None for g in (doc.get("groups") or {}).values())
    keys = {e["key"] for e in doc["entries"]}
    reused_overview = False
    if all_done:
        for old in olds:
            if old.get("overview") and {e["key"] for e in old.get("entries") or []} == keys:
                doc["overview"] = old["overview"]
                reused_overview = True
                break
    return n_e, n_g, reused_overview


def add_to_index(index: dict[str, dict], doc: dict) -> None:
    for e in (doc.get("entries") or []) + (doc.get("overflow_entries") or []):
        for c in e.get("cves") or []:
            index.setdefault(c, {"date": doc["date"], "key": e["key"]})


def empty_doc(date: str) -> dict:
    return {"version": VERSION, "priority_rule": PRIORITY_RULE, "date": date, "overview": None, "entries": [], "followups": [],
            "overflow_entries": [], "groups": {}, "alerts": [], "news": [], "errors": []}


def build_day(date: str, new_items: list[dict], prev_doc: dict | None, reported: dict[str, dict],
              max_entries: int, max_total: int | None = None,
              grouping: dict | None = None) -> tuple[dict, list[dict]]:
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
            set_priority(hit)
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
    to_summarize, overflow = assign_groups(doc, fresh, max_entries, max_total, grouping)
    doc["entries"] += to_summarize
    doc["overflow_entries"] += overflow
    return doc, to_summarize


def add_alerts(doc: dict, alerts: list[dict], reported: dict[str, dict]) -> int:
    """国内の注意喚起を doc["alerts"] に足す。タイトルの CVE が今日か以前の項目にあれば、related にリンク先を入れる。"""
    have = {a["id"] for a in doc.setdefault("alerts", [])}
    today = {c: e["key"] for e in doc["entries"] + doc["overflow_entries"] for c in e["cves"]}
    n = 0
    for a in alerts:
        if a["id"] in have:
            continue
        related = []
        for c in a.get("cves") or []:
            if c in today:
                related.append({"cve": c, "date": doc["date"], "key": today[c]})
            elif c in reported:
                related.append({"cve": c, **reported[c]})
        doc["alerts"].append({**a, "related": related})
        have.add(a["id"])
        n += 1
    return n


NEWS_FIELDS = ("id", "source", "source_name", "official", "title", "url", "published", "date")
NEWS_TOPIC_FIELDS = ("title_ja", "summary_ja", "impact_ja", "priority")
MAX_NEWS_TOPICS = 30


def news_key(article: dict) -> str:
    """記事の key（URL から作る。Claude との受け渡しとページのアンカーに使う）。"""
    return "news-" + hashlib.sha1(article["id"].encode("utf-8")).hexdigest()[:10]


def news_pending(doc: dict) -> bool:
    """ニュースがあり、まだ要約していないか。"""
    return bool(doc.get("news")) and doc.get("news_topics") is None


def reuse_news(doc: dict, olds: list[dict]) -> bool:
    """以前に作った同じ日のまとめから、記事の集まりが同じならニュースの要約を引き継ぐ。"""
    keys = {news_key(a) for a in doc.get("news") or []}
    if not keys:
        return False
    for old in olds:
        if old.get("news_topics") is not None and {news_key(a) for a in old.get("news") or []} == keys:
            doc["news_topics"] = [dict(t) for t in old["news_topics"]]
            return True
    return False


def claude_news_input(doc: dict, collected: list[dict]) -> list[dict]:
    """Claude に渡すニュース（見出しと RSS の抜粋だけ）。抜粋は data に保存しないので、収集した分（collected）から取る。"""
    excerpts = {a["id"]: a.get("excerpt") or "" for a in collected}
    return [{"key": news_key(a), "source_name": a.get("source_name"), "official": bool(a.get("official")),
             "title": a.get("title"), "excerpt": excerpts.get(a["id"], ""), "published": a.get("published")}
            for a in doc.get("news") or []]


def apply_news_topics(doc: dict, summaries: dict | None) -> bool:
    """Claude が書いた話題を doc["news_topics"] に入れる。要約がなければ False（news_topics は None のまま）。

    リンクは Claude の出力からは取らない。話題に入れる記事は key で受け取り、その日の記事にあるものだけを使う。
    1つの記事は最初の話題にだけ入れる。
    """
    raw = (summaries or {}).get("news")
    if raw is None:
        return False
    keys = {news_key(a) for a in doc.get("news") or []}
    used: set[str] = set()
    topics = []
    for t in raw:
        items = [k for k in dict.fromkeys(t.get("items") or []) if k in keys and k not in used]
        if not items or not t.get("title_ja") or not t.get("summary_ja"):
            continue
        used.update(items)
        topics.append({"key": items[0], "title_ja": t["title_ja"], "summary_ja": t["summary_ja"],
                       "impact_ja": t.get("impact_ja") or "",
                       "priority": t["priority"] if t.get("priority") in PRIORITY_ORDER else "中",
                       "items": items, "generated": True})
    doc["news_topics"] = topics
    return True


def add_news(doc: dict, news: list[dict]) -> int:
    """インシデント・ニュースを doc["news"] に足す。保存するのは見出し・URL・出典・公開日だけ（RSS の抜粋は入れない）。"""
    have = {n["id"] for n in doc.setdefault("news", [])}
    n = 0
    for a in news:
        if a["id"] in have:
            continue
        doc["news"].append({k: a.get(k) for k in NEWS_FIELDS})
        have.add(a["id"])
        n += 1
    return n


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


SUMMARY_FIELDS = ("title_ja", "summary_ja", "affected_ja", "action_ja")
GROUP_SUMMARY_FIELDS = ("title_ja", "summary_ja", "action_ja")


def sanitize_summaries(raw) -> dict | None:
    """Claude が書いた summaries.json を、決まった形（文字列の項目だけ）に絞る。

    要約の材料は外部から取得した文章なので、出力も信用しない。形が違うものは捨て、原文での掲載に回す。
    """
    if not isinstance(raw, dict):
        return None

    def pick(obj, fields):
        if not isinstance(obj, dict):
            return None
        out = {k: obj[k].strip() for k in fields if isinstance(obj.get(k), str) and obj[k].strip()}
        return out or None

    def table(key, fields):
        src = raw.get(key)
        if not isinstance(src, dict):
            return {}
        return {k: v for k, v in ((str(k), pick(s, fields)) for k, s in src.items()) if v}

    out = {"entries": table("entries", SUMMARY_FIELDS), "groups": table("groups", GROUP_SUMMARY_FIELDS)}
    if isinstance(raw.get("news"), list):  # ないときと、載せる話題がない（空のリスト）ときを分ける
        topics = []
        for t in raw["news"][:MAX_NEWS_TOPICS]:
            fields = pick(t, NEWS_TOPIC_FIELDS)
            items = t.get("items") if isinstance(t, dict) else None
            items = [k.strip() for k in items if isinstance(k, str) and k.strip()] if isinstance(items, list) else []
            if fields and items:
                topics.append({**fields, "items": items})
        out["news"] = topics
    if isinstance(raw.get("overview"), str) and raw["overview"].strip():
        out["overview"] = raw["overview"].strip()
    return out


def apply_summaries(entries: list[dict], summaries: dict | None) -> list[str]:
    """要約を entry に入れる。要約が得られなかった entry の key を返す。"""
    smap = (summaries or {}).get("entries") or {}
    missing = []
    for e in entries:
        s = smap.get(e["key"])
        fb = fallback_summary(e)
        if s:
            e["summary"] = {k: s.get(k) or fb[k] for k in SUMMARY_FIELDS}
            e["summary"]["priority"] = fb["priority"]  # 優先度は Claude に決めさせない
            e["summary"]["generated"] = True
            if s.get("summary_ja") and any(is_critical(x) for x in e["sources"]):
                e["summary"]["warned"] = True  # 警戒を促す文を要約に書かせた（ない項目には、表示のときに1行足す）
        else:
            e["summary"] = fb
            missing.append(e["key"])
    return missing


def claude_input(entries: list[dict]) -> list[dict]:
    """Claude に渡す形（説明文などに絞る）。priority は決めた優先度、critical は CVSS 9.0 以上か（要約で警戒を促す）。"""
    keep = ("id", "source", "title", "description", "severity", "cvss", "cves", "products", "published", "url", "extra")
    return [{"key": e["key"], "cves": e["cves"], "priority": entry_default_priority(e),
             "critical": any(is_critical(s) for s in e["sources"]), "sources": [{k: s.get(k) for k in keep} for s in e["sources"]]}
            for e in entries]


# ---------------------------------------------------------------- 続報による引き上げ（EPSS・SSVC・KEV）

def current_priority(doc: dict, entry: dict, skip=lambda day: False) -> str:
    """続報（updates）で上がった分を含む、今の優先度。skip(日付) が真の続報は除く。"""
    prio = base_priority(doc, entry)
    for u in entry.get("updates") or []:
        if u.get("priority_to") in PRIORITY_ORDER and not skip(u["date"]):
            prio = higher(prio, u["priority_to"])
    return prio


def epss_tracking(data_dir: Path, before: str) -> tuple[dict[str, dict], str | None]:
    """before より前の日のデータから、EPSS を見張る entry の一覧と、直近に使った EPSS のモデルを返す。

    戻り値の1つ目: "日付|key" → {date, key, cves, level（通知済みの段階）, priority（今の優先度）}
    - 見張るのは watch_days 日以内に載せた entry（要約なしを含む）。KEV 掲載済み・CVE なしは除く
    - 通知済みの段階は、載せた時点の EPSS・その後の続報（updates）・モデル更新時の基準（epss.rebaseline）の最大
    """
    since = (Date.fromisoformat(before) - timedelta(days=P.WATCH_DAYS)).isoformat()
    tracked: dict[str, dict] = {}
    kev_cves: set[str] = set()
    model = None
    for path in sorted(data_dir.glob("*.json")):
        if path.stem >= before:
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        meta = doc.get("epss") or {}
        model = meta.get("model_version") or model
        for f in doc.get("followups") or []:
            if f["item"]["source"] == "kev":
                kev_cves.update(f["item"].get("cves") or [])
        if path.stem >= since:
            for e in (doc.get("entries") or []) + (doc.get("overflow_entries") or []):
                old = {p["cve"] for p in e.get("previous") or []}
                cves = [c for c in e.get("cves") or [] if c not in old]
                if not cves or any(is_kev(s) for s in e["sources"]):
                    continue
                ee = entry_epss(e)
                t = {"date": doc["date"], "key": e["key"], "cves": cves, "level": P.level(ee["score"]) if ee else 0,
                     "priority": current_priority(doc, e, lambda day: day >= before)}
                for u in e.get("updates") or []:
                    if u.get("kind") == "epss" and u["date"] < before:
                        t["level"] = max(t["level"], u["level"])
                tracked[f'{doc["date"]}|{e["key"]}'] = t
        for k, lv in (meta.get("rebaseline") or {}).items():
            if k in tracked:
                tracked[k]["level"] = max(tracked[k]["level"], lv)
    return {k: t for k, t in tracked.items() if not set(t["cves"]) & kev_cves}, model


def add_epss_followups(doc: dict, data_dir: Path, data: dict | None) -> int:
    """以前に載せた entry の EPSS が上の段階に上がっていれば、doc に続報を足す。足した件数を返す。

    EPSS のモデルが前回と変わった日（初回を含む）は、スコアが一斉に変わるため通知せず、
    今の段階を基準として doc["epss"]["rebaseline"] に記録する。
    """
    if not data:
        return 0
    tracked, prev_model = epss_tracking(data_dir, doc["date"])
    meta = doc.setdefault("epss", {})
    meta.update({"model_version": data["model_version"], "score_date": data["score_date"]})
    raised = []
    for k, t in tracked.items():
        e = P.best(t["cves"], data)
        if e and P.level(e["score"]) > t["level"]:
            raised.append((k, t, e))
    if prev_model != data["model_version"]:
        base = meta.setdefault("rebaseline", {})
        for k, _, e in raised:
            base[k] = max(base.get(k, 0), P.level(e["score"]))
        print(f"[info] EPSS のモデルが {prev_model} から {data['model_version']} に変わったため、"
              f"続報は出さずに基準を更新しました（{len(raised)}件）")
        return 0
    present = {f["item"]["id"] for f in doc["followups"]}
    added = 0
    for k, t, e in sorted(raised, key=lambda x: -x[2]["score"]):
        lv = P.level(e["score"])
        new_prio = higher(t["priority"], P.level_priority(lv))
        item = {
            "id": f'EPSS:{e["cve"]}:{doc["date"]}',
            "source": "epss",
            "title": f'EPSS が {P.fmt(e)}に上昇（{P.LEVELS[lv - 1]["min"] * 100:.0f}% 以上）',
            "description": "",
            "severity": None,
            "cvss": None,
            "cves": [e["cve"]],
            "products": [],
            "published": e["date"],
            "url": f'https://nvd.nist.gov/vuln/detail/{e["cve"]}',
            "extra": {"epss": e, "level": lv, "priority_from": t["priority"], "priority_to": new_prio},
        }
        if item["id"] in present:
            continue
        doc["followups"].append({"item": item, "original": {"date": t["date"], "key": t["key"], "cve": e["cve"]}})
        added += 1
    return added


def ssvc_rank(ssvc: dict | None) -> int:
    """悪用の状況の進み具合（2: 悪用確認、1: PoC 公開、0: どちらでもない）。"""
    return {"active": 2, "poc": 1}.get((ssvc or {}).get("exploitation"), 0)


def ssvc_tracking(data_dir: Path, before: str, days: int) -> list[dict]:
    """before より前の days 日に載せた entry のうち、SSVC を見張るもの（KEV 掲載済み・悪用確認済み・CVE なしは除く）。

    戻り値: {date, key, cves, sources, known（これまでに分かっている SSVC）, priority（今の優先度）} の一覧。
    before の日に出した続報は含めない（作り直しても同じ結果にするため）。後の日に出したものは、二重に出さないよう含める。
    """
    since = (Date.fromisoformat(before) - timedelta(days=days)).isoformat()
    tracked: list[dict] = []
    kev_cves: set[str] = set()
    for path in sorted(data_dir.glob("*.json")):
        if path.stem < since or path.stem == before:
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for f in doc.get("followups") or []:
            if f["item"]["source"] == "kev":
                kev_cves.update(f["item"].get("cves") or [])
        if path.stem > before:
            continue
        for e in (doc.get("entries") or []) + (doc.get("overflow_entries") or []):
            old = {p["cve"] for p in e.get("previous") or []}
            cves = [c for c in e.get("cves") or [] if c not in old]
            known = [s for s in map(item_ssvc, e["sources"]) if s]
            known += [u["ssvc"] for u in e.get("updates") or [] if u.get("kind") == "ssvc" and u["date"] != before]
            if not cves or any(is_kev(s) for s in e["sources"]) or any(ssvc_rank(s) == 2 for s in known):
                continue
            tracked.append({"date": doc["date"], "key": e["key"], "cves": cves, "sources": e["sources"], "known": known,
                            "priority": current_priority(doc, e, lambda day: day == before)})
    return [t for t in tracked if not set(t["cves"]) & kev_cves]


def add_ssvc_followups(doc: dict, tracked: list[dict], found: dict[str, dict]) -> int:
    """見張っている entry の SSVC（found: CVE → 今の評価）が進んでいれば、doc に続報を足す。足した件数を返す。

    続報にするのは、PoC 公開・悪用確認が新しく付いたときと、「自動化可能で影響が全面的」と評価されて優先度が上がるとき。
    """
    kev_today = {c for f in doc["followups"] if f["item"]["source"] == "kev" for c in f["item"].get("cves") or []}
    present = {f["item"]["id"] for f in doc["followups"]}
    added = []
    for t in tracked:
        hits = [found[c] for c in t["cves"] if c in found]
        if not hits or set(t["cves"]) & kev_today:
            continue
        new = max(hits, key=lambda v: (ssvc_rank(v), is_mass_exploitable(v)))
        prio = higher(t["priority"], rate(t["sources"] + [{"source": "ssvc", "extra": {"ssvc": new}}]))
        advanced = ssvc_rank(new) > max(map(ssvc_rank, t["known"]), default=0)
        spreading = is_mass_exploitable(new) and not any(map(is_mass_exploitable, t["known"])) and prio != t["priority"]
        ident = f'SSVC:{new["cve"]}:{doc["date"]}'
        if not (advanced or spreading) or ident in present:
            continue
        present.add(ident)
        label = {2: "悪用が確認されました", 1: "PoC（実証コード）が公開されました"}.get(
            ssvc_rank(new), "攻撃を自動化でき、影響が全面的と評価されました")
        added.append({
            "item": {"id": ident, "source": "ssvc", "title": f"CISA の評価: {label}", "description": "",
                     "severity": None, "cvss": None, "cves": [new["cve"]], "products": [], "published": new.get("date"),
                     "url": f'https://nvd.nist.gov/vuln/detail/{new["cve"]}',
                     "extra": {"ssvc": new, "priority_from": t["priority"], "priority_to": prio}},
            "original": {"date": t["date"], "key": t["key"], "cve": new["cve"]}})
    added.sort(key=lambda f: (-ssvc_rank(f["item"]["extra"]["ssvc"]), f["original"]["date"], f["original"]["key"]))
    doc["followups"] += added
    return len(added)


def followup_update(doc: dict, f: dict, target: dict, entry: dict) -> dict:
    """続報 f を、元の日（target）の entry に書き足す形にする。"""
    it, kind = f["item"], f["item"]["source"]
    ex = it["extra"]
    update = {"date": doc["date"], "kind": kind, "cve": f["original"]["cve"]}
    if kind == "epss":
        return {**update, "score": ex["epss"]["score"], "percentile": ex["epss"]["percentile"], "level": ex["level"],
                "priority_from": ex["priority_from"], "priority_to": ex["priority_to"]}
    if kind == "ssvc":
        update["ssvc"] = ex["ssvc"]
    before = current_priority(target, entry, lambda day: day >= doc["date"])
    return {**update, "priority_from": before,
            "priority_to": higher(before, ex["priority_to"] if kind == "ssvc" else default_priority(it))}


def apply_followup_updates(doc: dict, data_dir: Path) -> list[str]:
    """EPSS・SSVC・KEV の続報を、元の日の entry の updates に追記する（同じものは足さない）。書き換えた日付を返す。"""
    changed: dict[str, dict] = {}
    for f in doc.get("followups") or []:
        it, o = f["item"], f["original"]
        if it["source"] not in UPDATE_KINDS or o["date"] >= doc["date"]:
            continue
        path = data_dir / f'{o["date"]}.json'
        if o["date"] not in changed:
            if not path.exists():
                continue
            changed[o["date"]] = json.loads(path.read_text(encoding="utf-8"))
        target = changed[o["date"]]
        for e in (target.get("entries") or []) + (target.get("overflow_entries") or []):
            if e["key"] == o["key"]:
                if not any((u["date"], u["kind"], u["cve"]) == (doc["date"], it["source"], o["cve"])
                           for u in e.get("updates") or []):
                    update = followup_update(doc, f, target, e)
                    e.setdefault("updates", []).append(update)
                break
    for d, target in changed.items():
        finalize_doc(target)  # 照合用の items の優先度にも反映する
        (data_dir / f"{d}.json").write_text(json.dumps(target, ensure_ascii=False, indent=2), encoding="utf-8")
    return sorted(changed)


def remove_updates_since(data_dir: Path, start: str, end: str | None = None) -> list[str]:
    """start 以降（end を指定したら end まで）の日付で追記した updates を、start より前の日のデータから消す
    （作り直す前に使う）。書き換えた日付を返す。"""
    def hit_u(u: dict) -> bool:
        return u["date"] >= start and (end is None or u["date"] <= end)

    changed = []
    for path in sorted(data_dir.glob("*.json")):
        if path.stem >= start:
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        hit = False
        for e in (doc.get("entries") or []) + (doc.get("overflow_entries") or []):
            if any(hit_u(u) for u in e.get("updates") or []):
                e["updates"] = [u for u in e["updates"] if not hit_u(u)]
                if not e["updates"]:
                    del e["updates"]
                hit = True
        if hit:
            finalize_doc(doc)
            path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
            changed.append(path.stem)
    return changed


def final_priority(base: str, entry: dict) -> dict:
    """照合用の最終的な優先度。base に、後日の続報（entry の updates）で上がった分を反映する。

    {"priority": 優先度} を返し、EPSS の続報で上がったときは "epss_raised": True も付ける。
    """
    prio, by_epss = base, False
    for u in entry.get("updates") or []:
        if u.get("priority_to") in PRIORITY_ORDER:
            by_epss |= u.get("kind") == "epss" and higher(base, u["priority_to"]) != base
            prio = higher(prio, u["priority_to"])
    return {"priority": prio, **({"epss_raised": True} if by_epss else {})}


def drop_repeated_sentences(text: str) -> str:
    """続けて同じ文が書かれていたら1つにする（要約で警戒の文が2回書かれることがある）。"""
    parts = re.findall(r"[^。]*。|[^。]+$", text)
    return "".join(p for i, p in enumerate(parts) if i == 0 or p != parts[i - 1])


def finalize_doc(doc: dict) -> dict:
    """保存用に、vuln-check-local 互換の items / overflow_items を付ける（作り直しても同じ結果になる）。

    各件の priority は、まとめが決めた最終的な優先度（vuln-check-local はこれをそのまま使う）。
    - entries: 要約の優先度 ／ overflow_entries: 同じ基準で決めた優先度。どちらも後日の続報で上がった分を反映する
    - followups: EPSS・SSVC の続報は上げた先の優先度、それ以外は情報源だけで決めた優先度
    priority_rule がない（基準を変える前の）日は、以前の基準のままにする。
    """
    ruled = doc.get("priority_rule") == PRIORITY_RULE
    items = []
    for e in doc["entries"]:
        if (e.get("summary") or {}).get("summary_ja"):
            e["summary"]["summary_ja"] = drop_repeated_sentences(e["summary"]["summary_ja"])
        for s in e["sources"]:
            items.append({**s, "summary": e["summary"], **final_priority(base_priority(doc, e), e), "_entry": e["key"]})
    for f in doc["followups"]:
        it = f["item"]
        prio = it["extra"].get("priority_to") or (default_priority(it) if ruled else legacy_priority(it))
        items.append({**it, "summary": {"priority": prio, "title_ja": it["title"]}, "priority": prio,
                      "_followup": f["original"]})
    overflow_items = [{**s, **final_priority(base_priority(doc, e) if ruled else legacy_priority(s), e), "_entry": e["key"]}
                      for e in doc["overflow_entries"] for s in e["sources"]]
    doc["items"] = items
    doc["overflow_items"] = overflow_items
    return doc
