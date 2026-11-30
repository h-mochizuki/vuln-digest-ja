#!/usr/bin/env python3
"""脆弱性情報源から新着を収集し work/new_items.json に書き出す。

- 既読管理は state/seen.json。更新後の状態は work/seen.next.json に書き、
  render.py がレポート生成に成功した時点で state/seen.json に反映する。
- 標準ライブラリのみで動作する。
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from html import unescape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
STATE_PATH = ROOT / "state" / "seen.json"
WORK = ROOT / "work"

JST = timezone(timedelta(hours=9))
NOW = datetime.now(timezone.utc)
TODAY = NOW.astimezone(JST).date().isoformat()
UA = "vuln-digest-ja/1.0 (+https://github.com)"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, None: 4}

NS = {
    "rss": "http://purl.org/rss/1.0/",
    "rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "sec": "http://jvn.jp/rss/mod_sec/",
}


def http_get(url: str, headers: dict | None = None) -> tuple[bytes, dict]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=60) as res:
        return res.read(), dict(res.headers)


def trim(text: str | None) -> str:
    if not text:
        return ""
    text = re.sub(r"<[^>]+>", " ", unescape(text))
    text = re.sub(r"\s+", " ", text).strip()
    limit = CONFIG["description_max_chars"]
    return text if len(text) <= limit else text[:limit] + "…"


def severity_from_score(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else None


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    v = value.strip().replace("Z", "+00:00")
    # JVN は秒なし（2026-11-27T12:15+09:00）の形式がある
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})([+-]\d{2}:\d{2})$", v)
    if m:
        v = f"{m.group(1)}:00{m.group(2)}"
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- sources

# CVE → KEV の情報（全件）。JVN / GHSA の項目が KEV に載っているかの照合に使う
KEV_CATALOG: dict[str, dict] = {}


def collect_kev(cfg: dict, seen: dict, first_run: bool) -> list[dict]:
    body, _ = http_get(cfg["url"])
    data = json.loads(body)
    for v in data.get("vulnerabilities", []):
        KEV_CATALOG[v["cveID"]] = {
            "date_added": v.get("dateAdded"),
            "due_date": v.get("dueDate"),
            "ransomware": v.get("knownRansomwareCampaignUse"),
        }
    cutoff = (NOW - timedelta(days=CONFIG["initial_lookback_days"])).date().isoformat()
    items = []
    for v in data.get("vulnerabilities", []):
        cve = v["cveID"]
        if cve in seen:
            continue
        seen[cve] = TODAY
        if first_run and v.get("dateAdded", "") < cutoff:
            continue
        items.append({
            "id": cve,
            "source": "kev",
            "title": v.get("vulnerabilityName", cve),
            "description": trim(v.get("shortDescription")),
            "severity": None,
            "cvss": None,
            "cves": [cve],
            "products": [f'{v.get("vendorProject", "")} {v.get("product", "")}'.strip()],
            "published": v.get("dateAdded"),
            "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "extra": {
                "required_action": v.get("requiredAction"),
                "due_date": v.get("dueDate"),
                "ransomware": v.get("knownRansomwareCampaignUse"),
                "cwes": v.get("cwes", []),
            },
        })
    return items


def collect_jvn(cfg: dict, seen: dict, first_run: bool) -> list[dict]:
    body, _ = http_get(cfg["url"])
    root = ET.fromstring(body)
    cutoff = NOW - timedelta(days=CONFIG["initial_lookback_days"])
    items = []
    for it in root.findall("rss:item", NS):
        ident = it.findtext("sec:identifier", default="", namespaces=NS).strip()
        if not ident or ident in seen:
            continue
        seen[ident] = TODAY
        issued = parse_dt(it.findtext("dcterms:issued", namespaces=NS))
        if first_run and issued and issued < cutoff:
            continue

        best = None  # 最も新しい CVSS バージョンのスコアを採用
        for c in it.findall("sec:cvss", NS):
            try:
                ver, score = float(c.get("version", "0")), float(c.get("score", ""))
            except ValueError:
                continue
            if best is None or ver > best[0]:
                best = (ver, score, c.get("severity"), c.get("vector"))
        score = best[1] if best else None
        # JVNDB-xxxx-000xxx は JPCERT/CC が開発者と調整して公開したもの（国内製品が中心）。CVSS によらず含める
        jpcert = bool(re.search(r"-000\d+$", ident)) and cfg.get("always_include_jpcert", True)
        if not jpcert:
            if score is None and not cfg.get("include_unscored", False):
                continue
            if score is not None and score < cfg.get("min_cvss", 0):
                continue

        refs = it.findall("sec:references", NS)
        cves = [r.get("id") for r in refs if r.get("source") == "CVE" and r.get("id")]
        products = sorted({
            f'{c.get("vendor", "")} {c.get("product", "")}'.strip()
            for c in it.findall("sec:cpe", NS)
        } - {""})
        items.append({
            "id": ident,
            "source": "jvn",
            "title": it.findtext("rss:title", default=ident, namespaces=NS).strip(),
            "description": trim(it.findtext("rss:description", namespaces=NS)),
            "severity": severity_from_score(score),
            "cvss": score,
            "cves": cves,
            "products": products,
            "published": issued.isoformat() if issued else None,
            "url": it.findtext("rss:link", default="", namespaces=NS).strip(),
            "extra": {"cvss_vector": best[3] if best else None, "jpcert": jpcert},
        })
    return items


def collect_ghsa(cfg: dict, seen: dict, first_run: bool, last_run: datetime | None) -> list[dict]:
    if first_run or last_run is None:
        since = NOW - timedelta(days=CONFIG["initial_lookback_days"])
    else:
        since = last_run - timedelta(days=1)  # 取りこぼし防止に1日重複させる（既読で除外）
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f'Bearer {os.environ["GITHUB_TOKEN"]}'

    items = []
    for sev in cfg["severities"]:
        query = urllib.parse.urlencode({
            "type": "reviewed",
            "severity": sev,
            "published": f">={since.strftime('%Y-%m-%dT%H:%M:%SZ')}",
            "per_page": 100,
        })
        url = f"https://api.github.com/advisories?{query}"
        for _ in range(10):  # 最大10ページ
            body, res_headers = http_get(url, headers)
            for a in json.loads(body):
                gid = a["ghsa_id"]
                if gid in seen or a.get("withdrawn_at"):
                    continue
                seen[gid] = TODAY
                score = (a.get("cvss_severities") or {}).get("cvss_v3", {}).get("score") \
                    or (a.get("cvss") or {}).get("score") or None
                pkgs = [
                    {
                        "ecosystem": v["package"]["ecosystem"],
                        "name": v["package"]["name"],
                        "vulnerable": v.get("vulnerable_version_range"),
                        "patched": v.get("first_patched_version"),
                    }
                    for v in a.get("vulnerabilities") or [] if v.get("package")
                ]
                items.append({
                    "id": gid,
                    "source": "ghsa",
                    "title": a.get("summary") or gid,
                    "description": trim(a.get("description")),
                    "severity": a.get("severity"),
                    "cvss": score,
                    "cves": [a["cve_id"]] if a.get("cve_id") else [],
                    "products": [f'{p["ecosystem"]}:{p["name"]}' for p in pkgs],
                    "published": a.get("published_at"),
                    "url": a.get("html_url"),
                    "extra": {"packages": pkgs, "cwes": [c["cwe_id"] for c in a.get("cwes", [])]},
                })
            m = re.search(r'<([^>]+)>;\s*rel="next"', res_headers.get("Link", ""))
            if not m:
                break
            url = m.group(1)
    return items


# ---------------------------------------------------------------- main

def annotate_kev(items: list[dict]) -> None:
    """KEV の全件と照合し、載っている CVE があれば extra.kev に記録する。"""
    for it in items:
        hits = [c for c in it.get("cves", []) if c in KEV_CATALOG]
        if hits:
            it["extra"]["kev"] = {"cve": hits[0], **KEV_CATALOG[hits[0]]}


def prune(seen: dict, days: int | None) -> dict:
    if not days:
        return seen
    cutoff = (NOW - timedelta(days=days)).date().isoformat()
    return {k: v for k, v in seen.items() if v >= cutoff}


def main() -> int:
    state = json.loads(STATE_PATH.read_text(encoding="utf-8")) if STATE_PATH.exists() else {}
    seen_all = state.get("seen", {})
    last_run = parse_dt(state.get("last_run"))

    all_items, overflow, overflow_items, errors = [], {}, [], []
    cap = CONFIG["max_items_per_source"]
    for name, cfg in CONFIG["sources"].items():
        if not cfg.get("enabled", True):
            continue
        seen = dict(seen_all.get(name, {}))
        first_run = not seen
        try:
            if name == "kev":
                items = collect_kev(cfg, seen, first_run)
            elif name == "jvn":
                items = collect_jvn(cfg, seen, first_run)
            elif name == "ghsa":
                items = collect_ghsa(cfg, seen, first_run, last_run)
            else:
                continue
        except Exception as e:  # 1つの情報源の失敗で全体を止めない
            errors.append(f"{name}: {type(e).__name__}: {e}")
            print(f"[warn] {name} failed: {e}", file=sys.stderr)
            continue
        if name != "kev":
            annotate_kev(items)
        # KEV 掲載・JPCERT/CC 調整分を優先し、次に深刻度・CVSS の順で上限まで残す
        items.sort(key=lambda x: (not x["extra"].get("kev"), not x["extra"].get("jpcert"),
                                  SEVERITY_ORDER.get(x["severity"], 4), -(x["cvss"] or 0)))
        if len(items) > cap:
            overflow[name] = len(items) - cap
            # 上限を超えた分は要約せず、レポートの末尾に一覧だけ載せる（既読にはするので捨てない）
            overflow_items.extend(items[cap:])
            items = items[:cap]
        all_items.extend(items)
        seen_all[name] = prune(seen, cfg.get("seen_retention_days"))
        print(f"[info] {name}: {len(items)} new item(s)" + (f" (+{overflow[name]} overflow)" if name in overflow else ""))

    WORK.mkdir(exist_ok=True)
    (WORK / "new_items.json").write_text(json.dumps({
        "date": TODAY,
        "generated_at": NOW.isoformat(),
        "items": all_items,
        "overflow": overflow,
        "errors": errors,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    (WORK / "overflow_items.json").write_text(json.dumps(overflow_items, ensure_ascii=False, indent=2), encoding="utf-8")
    (WORK / "seen.next.json").write_text(json.dumps({
        "last_run": NOW.isoformat(),
        "seen": seen_all,
    }, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")

    has_new = "true" if all_items else "false"
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            f.write(f"has_new={has_new}\ncount={len(all_items)}\n")
    print(f"[info] total: {len(all_items)} new item(s), has_new={has_new}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
