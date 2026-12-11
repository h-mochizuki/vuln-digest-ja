#!/usr/bin/env python3
"""脆弱性情報源から新着を収集し work/new_items.json に書き出す。

- 既読管理は state/seen.json。更新後の状態は work/seen.next.json に書き、
  render.py がレポート生成に成功した時点で state/seen.json に反映する。
- EPSS の全件（CSV.gz）を work/epss_scores.csv.gz に保存し、各項目に extra.epss を付ける
  （prepare.py が、以前に載せた項目の EPSS の続報を判定するのにも使う）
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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import epss as P  # noqa: E402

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
        KEV_CATALOG[v["cveID"]] = kev_catalog_entry(v)
    cutoff = (NOW - timedelta(days=CONFIG["initial_lookback_days"])).date().isoformat()
    items = []
    for v in data.get("vulnerabilities", []):
        cve = v["cveID"]
        if cve in seen:
            continue
        seen[cve] = TODAY
        if first_run and v.get("dateAdded", "") < cutoff:
            continue
        items.append(kev_item(v))
    return items


def kev_references(v: dict) -> list[str]:
    """KEV の notes 欄から、ベンダーのアドバイザリなどの URL を取り出す（NVD は情報源のリンクと重なるので除く）。"""
    urls = re.findall(r"https?://[^\s;,]+", v.get("notes") or "")
    return [u for u in dict.fromkeys(u.rstrip(".)") for u in urls) if "nvd.nist.gov" not in u]


def kev_catalog_entry(v: dict) -> dict:
    """KEV の全件照合用（JVN / GHSA の項目に extra.kev として付ける）。"""
    return {
        "date_added": v.get("dateAdded"),
        "due_date": v.get("dueDate"),
        "ransomware": v.get("knownRansomwareCampaignUse"),
        "references": kev_references(v),
    }


def kev_item(v: dict) -> dict:
    cve = v["cveID"]
    return {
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
            "references": kev_references(v),
        },
    }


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

        item = jvn_item(it, cfg, ident, issued)
        if item:
            items.append(item)
    return items


def jvn_item(it, cfg: dict, ident: str, issued: datetime | None) -> dict | None:
    """RSS の item を変換する。対象外（CVSS が低いなど）なら None。"""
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
            return None
        if score is not None and score < cfg.get("min_cvss", 0):
            return None

    refs = it.findall("sec:references", NS)
    cves = [r.get("id") for r in refs if r.get("source") == "CVE" and r.get("id")]
    products = sorted({
        f'{c.get("vendor", "")} {c.get("product", "")}'.strip()
        for c in it.findall("sec:cpe", NS)
    } - {""})
    return {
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
    }


def collect_ghsa(cfg: dict, seen: dict, first_run: bool, last_run: datetime | None) -> list[dict]:
    if first_run or last_run is None:
        since = NOW - timedelta(days=CONFIG["initial_lookback_days"])
    else:
        since = last_run - timedelta(days=1)  # 取りこぼし防止に1日重複させる（既読で除外）
    items = []
    for sev in cfg["severities"]:
        for a in ghsa_query(sev, f">={since.strftime('%Y-%m-%dT%H:%M:%SZ')}"):
            gid = a["ghsa_id"]
            if gid in seen or a.get("withdrawn_at"):
                continue
            seen[gid] = TODAY
            items.append(ghsa_item(a))
    return items


def ghsa_query(severity: str, published: str):
    """GitHub Advisory（reviewed）を公開日の条件で取得する。カーソル方式でページを送る。"""
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f'Bearer {os.environ["GITHUB_TOKEN"]}'
    query = urllib.parse.urlencode({"type": "reviewed", "severity": severity, "published": published, "per_page": 100})
    url = f"https://api.github.com/advisories?{query}"
    for _ in range(50):  # 最大5,000件
        body, res_headers = http_get(url, headers)
        yield from json.loads(body)
        m = re.search(r'<([^>]+)>;\s*rel="next"', res_headers.get("Link", ""))
        if not m:
            break
        url = m.group(1)


def ghsa_cvss(a: dict) -> tuple[float | None, str | None]:
    """(スコア, ベクタ)。CVSS v3 を優先し、なければ旧形式の cvss、ベクタだけ v4 にも頼る。"""
    sev = a.get("cvss_severities") or {}
    for c in (sev.get("cvss_v3") or {}, a.get("cvss") or {}):
        if c.get("score"):
            return c["score"], c.get("vector_string")
    return None, (sev.get("cvss_v4") or {}).get("vector_string")


def ghsa_item(a: dict) -> dict:
    score, vector = ghsa_cvss(a)
    pkgs = [
        {
            "ecosystem": v["package"]["ecosystem"],
            "name": v["package"]["name"],
            "vulnerable": v.get("vulnerable_version_range"),
            "patched": v.get("first_patched_version"),
        }
        for v in a.get("vulnerabilities") or [] if v.get("package")
    ]
    return {
        "id": a["ghsa_id"],
        "source": "ghsa",
        "title": a.get("summary") or a["ghsa_id"],
        "description": trim(a.get("description")),
        "severity": a.get("severity"),
        "cvss": score,
        "cves": [a["cve_id"]] if a.get("cve_id") else [],
        "products": [f'{p["ecosystem"]}:{p["name"]}' for p in pkgs],
        "published": a.get("published_at"),
        "url": a.get("html_url"),
        "extra": {"packages": pkgs, "cwes": [c["cwe_id"] for c in a.get("cwes", [])], "cvss_vector": vector},
    }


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

    all_items, errors = [], []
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
        all_items.extend(items)
        seen_all[name] = prune(seen, cfg.get("seen_retention_days"))
        print(f"[info] {name}: {len(items)} new item(s)")

    WORK.mkdir(exist_ok=True)
    epss_path = WORK / "epss_scores.csv.gz"
    epss_path.unlink(missing_ok=True)
    if P.ENABLED:
        try:  # 取得に失敗しても、EPSS なしで続ける
            P.download(P.CFG["url"], epss_path)
            data = P.load(epss_path)
            P.annotate(all_items, data)
            print(f"[info] epss: {data['score_date']}（{data['model_version']}）{len(data['scores'])}件")
        except Exception as e:
            epss_path.unlink(missing_ok=True)
            errors.append(f"epss: {type(e).__name__}: {e}")
            print(f"[warn] epss failed: {e}", file=sys.stderr)

    (WORK / "new_items.json").write_text(json.dumps({
        "date": TODAY,
        "generated_at": NOW.isoformat(),
        "items": all_items,
        "errors": errors,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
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
