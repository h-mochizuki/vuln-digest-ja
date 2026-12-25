#!/usr/bin/env python3
"""脆弱性情報源から、対象日（日本時間）の分を収集し work/new_items.json に書き出す。

  python3 scripts/collect.py                       # 確定（既定）: 前日分
  python3 scripts/collect.py --date 2026-12-10     # 確定: 指定した日の分
  python3 scripts/collect.py --mode today          # 速報: 今日の 0:00 から今までの分

- KEV は追加日、JVN・GitHub Advisory は公開日、国内の注意喚起は公開日（いずれも日本時間）で対象日を決める。
- 対象日より前（late_days 日以内）の日付で、どの日のデータ（data/*.json）にもまだ載っていないものは、
  遅れて出てきたものとして対象日に入れる。既読の記録は持たないので、同じ日に何度実行しても同じものを集める。
- JVN の新着 RSS（約500件）から対象日の分が押し出されていたら、jvn_gap として記録する。その後 late_days 日の間、
  年ごとの RSS が更新されたら読み、欠けた日の項目だけを、遅れて出てきたものとして拾う
- EPSS は対象日の前日の日付のスコア（なければ最新）を work/epss_scores.csv.gz に保存し、各項目に extra.epss を付ける
  （prepare.py が、以前に載せた項目の EPSS の続報を判定するのにも使う）
- JPCERT/CC の注意喚起・IPA の重要なセキュリティ情報は、項目にはせず alerts として書き出す。
  タイトルに CVE があれば、その CVE の項目に extra.alerts を付ける
- セキュリティ全般のインシデント・ニュース（RSS のタイトルと抜粋だけ）は、項目にはせず news として書き出す。
  公開日（日本時間）が対象日のものだけを拾い、遅れて出てきたものは拾わない。1日 max_per_day 件まで
- CISA Vulnrichment の SSVC（悪用の状況: none / poc / active など）を、各項目に extra.ssvc として付ける。
  以前に載せた項目の今の評価も ssvc_watch に入れる（後から付いた PoC 公開・悪用確認を、prepare.py が続報にする）
- 標準ライブラリのみで動作する。
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime, parsedate_to_datetime
from html import unescape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import entries as E  # noqa: E402
import epss as P  # noqa: E402
import net as N  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
DATA = ROOT / "data"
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
    """一時的な失敗は再試行する（net.py）。"""
    return N.get(url, {"User-Agent": UA, **(headers or {})}, timeout=60)


def trim(text: str | None, limit: int | None = None) -> str:
    if not text:
        return ""
    text = re.sub(r"<[^>]+>", " ", unescape(text))
    text = re.sub(r"\s+", " ", text).strip()
    limit = limit or CONFIG["description_max_chars"]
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


def parse_rfc822(value: str | None) -> datetime | None:
    """RSS 2.0 の pubDate（Sat, 19 Dec 2026 10:26:32 -0500）を読む。"""
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value.strip())
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- sources

# CVE → KEV の情報（全件）。JVN / GHSA の項目が KEV に載っているかの照合に使う
KEV_CATALOG: dict[str, dict] = {}
# CVE → 国内の注意喚起（RSS に載っている分すべて）
ALERT_CATALOG: dict[str, list[dict]] = {}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def jst_date(dt: datetime | None) -> str | None:
    return dt.astimezone(JST).date().isoformat() if dt else None


class Scope:
    """対象日の分と、遅れて出てきた分（start〜対象日の前日で、まだどの日にも載っていないもの）を選ぶ。"""

    def __init__(self, date: str, late_days: int, known: set[str]):
        self.date = date
        self.start = (datetime.fromisoformat(date) - timedelta(days=late_days)).date().isoformat()
        self.known = known
        self.late_ids: set[str] = set()  # 対象日より前の日付のもの（ログ用）

    def __call__(self, ident: str, d: str | None) -> bool:
        if not d or not (self.start <= d <= self.date) or ident in self.known:
            return False
        if d < self.date:
            self.late_ids.add(ident)
        return True


def collect_kev(cfg: dict, scope) -> list[dict]:
    body, _ = http_get(cfg["url"])
    data = json.loads(body)
    items = []
    for v in data.get("vulnerabilities", []):
        KEV_CATALOG[v["cveID"]] = kev_catalog_entry(v)
        if scope(v["cveID"], v.get("dateAdded")):  # KEV の追加日は米国の日付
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
            "vendors": [v["vendorProject"]] if v.get("vendorProject") else [],
        },
    }


def jvn_gap(issued: list[datetime], date: str) -> str | None:
    """新着 RSS が対象日の途中からしかなければ、その旨の文を返す。

    新着 RSS は新しい順に約500件しかないので、公開が多い日は、対象日の早い時間の分が押し出されて欠けることがある。
    取得そのものは成功するため、ここで調べないと気づけない。
    """
    if not issued:
        return None
    oldest = min(issued).astimezone(JST)
    if oldest <= datetime.fromisoformat(date).replace(tzinfo=JST):
        return None
    return (f"新着 RSS（{len(issued)}件）に {oldest:%Y-%m-%d %H:%M} より前の分がなく、"
            f"{date} の JVN の項目が欠けている可能性があります（年ごとの RSS に載りしだい、毎朝の実行で補います）")


def collect_jvn(cfg: dict, scope, errors: list[str]) -> list[dict]:
    body, _ = http_get(cfg["url"])
    root = ET.fromstring(body)
    items = []
    all_issued = []
    for it in root.findall("rss:item", NS):
        ident = it.findtext("sec:identifier", default="", namespaces=NS).strip()
        issued = parse_dt(it.findtext("dcterms:issued", namespaces=NS))
        if issued:
            all_issued.append(issued)
        if not ident or not scope(ident, jst_date(issued)):
            continue
        item = jvn_item(it, cfg, ident, issued)
        if item:
            items.append(item)
    gap = jvn_gap(all_issued, scope.date)
    if gap:
        errors.append(f"jvn: {gap}")
        print(f"[warn] jvn: {gap}", file=sys.stderr)
    return items


def jvn_backfill_state(data_dir: Path, scope) -> tuple[list[str], dict[str, str]]:
    """(JVN が欠けた可能性のある日, 読み終えた年ごとの RSS の Last-Modified)。scope の期間の、対象日より前の日を調べる。"""
    gaps, read = [], {}
    for path in sorted(data_dir.glob("*.json")):  # 古い順。後の日の記録で上書きする
        if not scope.start <= path.stem < scope.date:
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("jvn_gap"):
            gaps.append(path.stem)
        read.update(doc.get("jvn_year_feeds") or {})
    return gaps, read


def backfill_jvn(cfg: dict, scope, gaps: list[str], read: dict[str, str], have: set[str]) -> tuple[list[dict], dict[str, str]]:
    """欠けた可能性のある日（gaps）の JVN の項目を、年ごとの RSS から拾う。(項目, 今回読んだ RSS の Last-Modified) を返す。

    年ごとの RSS は大きい（1年分で100MB 前後）うえ、週1回ほどしか更新されない。前に読んだとき（初回は欠けた日の初め）
    より後に更新されたものだけを取得する。更新がなければ、サーバーは中身のない 304 を返す。
    RSS は ID の年で分かれていて、年明けは前年の ID も多いので、前年の分も読む。
    """
    items: list[dict] = []
    now_read: dict[str, str] = {}
    first = datetime.fromisoformat(gaps[0]).replace(tzinfo=JST).astimezone(timezone.utc)
    years = sorted({int(g[:4]) - n for g in gaps for n in (0, 1)})
    for year in years:
        since = read.get(str(year)) or format_datetime(first, usegmt=True)
        try:
            body, headers = http_get(cfg["year_url"].format(year=year), {"If-Modified-Since": since})
        except urllib.error.HTTPError as e:
            if e.code == 304:
                print(f"[info] jvn: {year} 年分の RSS は {since} から更新されていません")
                continue
            raise
        for _, el in ET.iterparse(io.BytesIO(body), events=("end",)):
            if el.tag != f'{{{NS["rss"]}}}item':
                continue
            ident = el.findtext("sec:identifier", default="", namespaces=NS).strip()
            issued = parse_dt(el.findtext("dcterms:issued", namespaces=NS))
            d = jst_date(issued)
            if d in gaps and ident and ident not in have and scope(ident, d):
                have.add(ident)
                item = jvn_item(el, cfg, ident, issued)
                if item:
                    items.append(item)
            el.clear()
        modified = next((v for k, v in headers.items() if k.lower() == "last-modified"), None)
        if modified:
            now_read[str(year)] = modified
    print(f"[info] jvn: {'・'.join(gaps)} の欠けた分を年ごとの RSS から {len(items)}件拾いました")
    return items, now_read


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
    cpes = it.findall("sec:cpe", NS)
    products = sorted({f'{c.get("vendor", "")} {c.get("product", "")}'.strip() for c in cpes} - {""})
    vendors = sorted({(c.get("vendor") or "").strip() for c in cpes} - {""})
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
        "extra": {"cvss_vector": best[3] if best else None, "jpcert": jpcert, "vendors": vendors},
    }


def collect_ghsa(cfg: dict, scope) -> list[dict]:
    since = datetime.fromisoformat(scope.start).replace(tzinfo=JST).astimezone(timezone.utc)
    items = []
    for sev in cfg["severities"]:
        for a in ghsa_query(sev, f">={since.strftime('%Y-%m-%dT%H:%M:%SZ')}"):
            if a.get("withdrawn_at"):
                continue
            if scope(a["ghsa_id"], jst_date(parse_dt(a.get("published_at")))):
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


# ---------------------------------------------------------------- 国内の注意喚起（JPCERT/CC・IPA）

def alert_title(source: str, title: str) -> tuple[str, bool]:
    """(表示用のタイトル, 更新か)。JPCERT/CC は「注意喚起: 」と末尾の（公開）（更新）、IPA は「更新：」を外す。"""
    title = re.sub(r"\s+", " ", title).strip()
    updated = False
    if source == "jpcert":
        title = re.sub(r"^注意喚起\s*[:：]\s*", "", title)
        m = re.search(r"\s*[(（](公開|更新)[)）]$", title)
        if m:
            updated = m.group(1) == "更新"
            title = title[:m.start()]
    else:
        m = re.match(r"^更新\s*[:：]\s*", title)
        if m:
            updated, title = True, title[m.end():]
    return title.strip(), updated


def fetch_alerts(source: str, url: str) -> list[dict]:
    """RSS（RSS 1.0）の注意喚起を読む。JPCERT/CC の RSS は注意喚起以外も含むので、注意喚起だけにする。"""
    body, _ = http_get(url)
    root = ET.fromstring(body)
    out = []
    for it in root.findall("rss:item", NS):
        raw = it.findtext("rss:title", default="", namespaces=NS)
        link = it.findtext("rss:link", default="", namespaces=NS).strip()
        if not link or (source == "jpcert" and not re.match(r"^\s*注意喚起", raw)):
            continue
        title, updated = alert_title(source, raw)
        dt = parse_dt(it.findtext("dc:date", namespaces=NS))
        out.append({"id": link, "source": source, "title": title, "url": link, "updated": updated,
                    "date": dt.astimezone(JST).date().isoformat() if dt else None,
                    "cves": sorted(set(CVE_RE.findall(raw)))})
    return out


def collect_alerts(cfg: dict, scope) -> tuple[list[dict], list[str]]:
    """注意喚起を取得し、ALERT_CATALOG を作る。(scope で選んだ注意喚起, エラー) を返す。"""
    new, errors = [], []
    for source in ("jpcert", "ipa"):
        url = (cfg.get(source) or {}).get("url")
        if not url:
            continue
        try:
            alerts = fetch_alerts(source, url)
        except Exception as e:  # 1つの発行元の失敗で全体を止めない
            errors.append(f"{source}: {type(e).__name__}: {e}")
            print(f"[warn] {source} failed: {e}", file=sys.stderr)
            continue
        # RSS は新しい順。同じ注意喚起の更新は同じ URL なので、最初に見たもの（最新）を使う
        for a in alerts:
            for c in a["cves"]:
                if all(x["url"] != a["url"] for x in ALERT_CATALOG.get(c, [])):
                    ALERT_CATALOG.setdefault(c, []).append(
                        {k: a[k] for k in ("source", "title", "url", "date")})
        before = len(new)
        for a in reversed(alerts):  # 古い順
            if scope(a["id"], a["date"]):
                new.append(a)
        print(f"[info] {source}: 注意喚起 {len(new) - before}件")
    return new, errors


def annotate_alerts(items: list[dict]) -> None:
    """タイトルに CVE がある注意喚起と照合し、該当すれば extra.alerts に記録する。"""
    for it in items:
        hits = [a for c in it.get("cves") or [] for a in ALERT_CATALOG.get(c, [])]
        if hits:
            it.setdefault("extra", {})["alerts"] = list({a["url"]: a for a in hits}.values())


# ---------------------------------------------------------------- インシデント・ニュース

def parse_feed(body: bytes) -> list[dict]:
    """RSS 1.0（RDF）と RSS 2.0 の記事を {title, link, description, dt} の一覧にする（フィードの順のまま）。"""
    root = ET.fromstring(body)
    if root.tag == f"{{{NS['rdf']}}}RDF":
        items = root.findall("rss:item", NS)
        title_tag, link_tag, desc_tag = "rss:title", "rss:link", "rss:description"
    else:
        items = root.findall("channel/item")
        title_tag, link_tag, desc_tag = "title", "link", "description"
    out = []
    for it in items:
        dt = parse_dt(it.findtext("dc:date", namespaces=NS)) or parse_rfc822(it.findtext("pubDate"))
        out.append({"title": it.findtext(title_tag, default="", namespaces=NS),
                    "link": it.findtext(link_tag, default="", namespaces=NS).strip(),
                    "description": it.findtext(desc_tag, default="", namespaces=NS),
                    "dt": dt})
    return out


def news_article(source: str, name: str, raw: dict, excerpt_chars: int) -> dict | None:
    """フィードの記事を news の形にする。リンク・タイトル・公開日のどれかがないものは捨てる。"""
    title = re.sub(r"\s+", " ", unescape(raw["title"])).strip()
    link = raw["link"]
    if not (title and raw["dt"] and re.match(r"^https?://", link)):
        return None
    return {"id": link, "source": source, "source_name": name, "title": title, "url": link,
            "published": raw["dt"].isoformat(), "date": raw["dt"].astimezone(JST).date().isoformat(),
            "excerpt": trim(raw["description"], excerpt_chars)}


def pick_news(articles: list[dict], limit: int) -> list[dict]:
    """1日分の記事から limit 件を選ぶ。1つの情報源に偏らないよう、情報源ごとに新しい順で1件ずつ交互に取る。"""
    by_source: dict[str, list[dict]] = {}
    for a in sorted(articles, key=lambda a: a["published"], reverse=True):
        by_source.setdefault(a["source"], []).append(a)
    picked: list[dict] = []
    queues = list(by_source.values())
    while len(picked) < limit and any(queues):
        for q in queues:
            if q and len(picked) < limit:
                picked.append(q.pop(0))
    return sorted(picked, key=lambda a: a["published"], reverse=True)


def collect_news(cfg: dict, want) -> tuple[list[dict], list[str]]:
    """ニュースの RSS を取得し、want(id, 日付) で選んだ記事を、日付ごとに max_per_day 件までにして返す。

    記事の本文は取得しない（タイトルと RSS の抜粋だけ）。同じ URL が複数の情報源にあれば、設定で先のものを使う。
    """
    excerpt_chars = int(cfg.get("excerpt_max_chars", 300))
    limit = int(cfg.get("max_per_day", 40))
    seen: set[str] = set()
    by_date: dict[str, list[dict]] = {}
    errors = []
    for source, feed in (cfg.get("feeds") or {}).items():
        if not feed.get("enabled", True) or not feed.get("url"):
            continue
        try:
            raws = parse_feed(http_get(feed["url"])[0])
        except Exception as e:  # 1つの情報源の失敗で全体を止めない
            errors.append(f"{source}: {type(e).__name__}: {e}")
            print(f"[warn] {source} failed: {e}", file=sys.stderr)
            continue
        n = 0
        for raw in raws:
            a = news_article(source, feed.get("name") or source, raw, excerpt_chars)
            if not a or a["id"] in seen or not want(a["id"], a["date"]):
                continue
            seen.add(a["id"])
            a["official"] = bool(feed.get("official"))  # 公式発表か（既定は報道）
            by_date.setdefault(a["date"], []).append(a)
            n += 1
        print(f"[info] {source}: ニュース {n}件（フィード全体 {len(raws)}件）")
    news = []
    for d in sorted(by_date):
        picked = pick_news(by_date[d], limit)
        if len(picked) < len(by_date[d]):
            print(f"[info] news: {d} は {len(by_date[d])}件のうち {limit}件に絞りました")
        news += picked
    return news, errors


# ---------------------------------------------------------------- CISA Vulnrichment（SSVC）

SSVC_ORDER = {"active": 0, "poc": 1, "none": 2}


def vulnrichment_url(cve: str) -> str:
    _, year, num = cve.split("-", 2)
    bucket = (num[:-3] or "0") + "xxx"
    return CONFIG["vulnrichment"]["url"].format(year=year, bucket=bucket, cve=cve)


def fetch_ssvc(cve: str) -> dict | None:
    """CISA ADP の SSVC。まだ評価されていない CVE（ファイルがない）は None。"""
    try:
        body, _ = http_get(vulnrichment_url(cve))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    doc = json.loads(body)
    for adp in (doc.get("containers") or {}).get("adp") or []:
        for m in adp.get("metrics") or []:
            other = m.get("other") or {}
            if other.get("type") != "ssvc":
                continue
            opts = {k: v for o in (other.get("content") or {}).get("options") or [] for k, v in o.items()}
            return {"cve": cve, "exploitation": (opts.get("Exploitation") or "").lower() or None,
                    "automatable": (opts.get("Automatable") or "").lower() or None,
                    "technical_impact": (opts.get("Technical Impact") or "").lower() or None,
                    "date": ((other.get("content") or {}).get("timestamp") or "")[:10] or None}
    return None


def fetch_ssvc_all(cves: list[str], label: str = "") -> tuple[dict[str, dict], str | None]:
    """CVE ごとの SSVC（CVE → 評価）と、取得の失敗が多かったときのエラー文を返す。"""
    if not cves:
        return {}, None
    failed = 0

    def get(c):
        nonlocal failed
        try:
            return c, fetch_ssvc(c)
        except Exception:
            failed += 1
            return c, None

    with ThreadPoolExecutor(max_workers=CONFIG["vulnrichment"].get("workers", 8)) as ex:
        found = {c: v for c, v in ex.map(get, cves) if v}
    print(f"[info] vulnrichment{label}: {len(cves)}件中 {len(found)}件に SSVC あり（取得失敗 {failed}件）")
    if failed >= max(5, len(cves) // 5):
        return found, f"vulnrichment{label}: {len(cves)}件中 {failed}件の取得に失敗"
    return found, None


def annotate_ssvc(items: list[dict]) -> str | None:
    """各項目に extra.ssvc（CVE の中で悪用の状況が最も進んだもの）を付ける。取得の失敗が多ければ、エラー文を返す。"""
    found, err = fetch_ssvc_all(sorted({c for it in items for c in it.get("cves") or []}))
    for it in items:
        hits = [found[c] for c in it.get("cves") or [] if c in found]
        if hits:
            it.setdefault("extra", {})["ssvc"] = min(hits, key=lambda v: SSVC_ORDER.get(v["exploitation"], 3))
    return err


def watch_ssvc(date: str) -> tuple[dict[str, dict], str | None]:
    """以前に載せた項目（vulnrichment.watch_days 日以内）の、今の SSVC。prepare.py が続報の判定に使う。"""
    tracked = E.ssvc_tracking(DATA, date, int(CONFIG["vulnrichment"].get("watch_days", 0)))
    return fetch_ssvc_all(sorted({c for t in tracked for c in t["cves"]}), "（以前に載せた項目）")


# ---------------------------------------------------------------- main

def annotate_kev(items: list[dict]) -> None:
    """KEV の全件と照合し、載っている CVE があれば extra.kev に記録する。"""
    for it in items:
        hits = [c for c in it.get("cves", []) if c in KEV_CATALOG]
        if hits:
            it["extra"]["kev"] = {"cve": hits[0], **KEV_CATALOG[hits[0]]}


def load_epss(date: str, mode: str) -> tuple[dict | None, str | None]:
    """対象日の前日の日付のスコア（毎朝の実行・rebuild.py と同じ）を取得する。速報で未公開なら最新を使う。"""
    path = WORK / "epss_scores.csv.gz"
    path.unlink(missing_ok=True)
    prev = (datetime.fromisoformat(date) - timedelta(days=1)).date().isoformat()
    urls = [P.CFG["archive_url"].format(date=prev)] + ([P.CFG["url"]] if mode == "today" else [])
    err = None
    for url in urls:
        try:
            P.download(url, path)
            return P.load(path), None
        except Exception as e:
            path.unlink(missing_ok=True)
            err = f"epss: {type(e).__name__}: {e}"
            print(f"[warn] epss failed ({url}): {e}", file=sys.stderr)
    return None, err


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=("daily", "today"), default="daily",
                    help="daily: 確定（既定は前日分） ／ today: 今日の速報")
    ap.add_argument("--date", help="確定で作る日（YYYY-MM-DD、日本時間）。既定は前日")
    args = ap.parse_args()
    if args.mode == "today":
        if args.date:
            ap.error("--date は --mode daily でだけ指定できます")
        date = TODAY
    else:
        date = args.date or (datetime.fromisoformat(TODAY) - timedelta(days=1)).date().isoformat()
        if date >= TODAY:
            ap.error(f"確定で作れるのは前日以前です（{date}）。今日の分は --mode today を使ってください")
    scope = Scope(date, int(CONFIG.get("late_days", 7)), E.known_ids(DATA, date))
    print(f"[info] 対象日: {date}（{'速報' if args.mode == 'today' else '確定'}。遅れて出てきたものは {scope.start} 以降を拾う）")

    all_items, errors = [], []
    jvn_gap_found, jvn_year_feeds = False, {}
    for name, cfg in CONFIG["sources"].items():
        if not cfg.get("enabled", True):
            continue
        try:
            if name == "kev":
                items = collect_kev(cfg, scope)
            elif name == "jvn":
                n_errors = len(errors)
                items = collect_jvn(cfg, scope, errors)
                jvn_gap_found = len(errors) > n_errors
                gaps, read = jvn_backfill_state(DATA, scope)
                if gaps and args.mode == "daily":
                    try:  # 失敗しても新着 RSS の分は載せる。読んだ記録が残らないので、次の実行でまた試す
                        more, jvn_year_feeds = backfill_jvn(cfg, scope, gaps, read, {i["id"] for i in items})
                        items += more
                    except Exception as e:
                        errors.append(f"jvn（{'・'.join(gaps)} の欠けた分）: {type(e).__name__}: {e}")
                        print(f"[warn] jvn backfill failed: {e}", file=sys.stderr)
            elif name == "ghsa":
                items = collect_ghsa(cfg, scope)
            else:
                continue
        except Exception as e:  # 1つの情報源の失敗で全体を止めない
            errors.append(f"{name}: {type(e).__name__}: {e}")
            print(f"[warn] {name} failed: {e}", file=sys.stderr)
            continue
        if name != "kev":
            annotate_kev(items)
        all_items.extend(items)
        late = sum(1 for it in items if it["id"] in scope.late_ids)
        print(f"[info] {name}: {len(items)} item(s)（うち遅れて出てきたもの {late}件）")

    alerts: list[dict] = []
    acfg = CONFIG.get("alerts") or {}
    if acfg.get("enabled"):
        alerts, errs = collect_alerts(acfg, scope)
        errors += [f"alerts: {e}" for e in errs]
        annotate_alerts(all_items)
    news: list[dict] = []
    ncfg = CONFIG.get("news") or {}
    if ncfg.get("enabled"):
        news, errs = collect_news(ncfg, lambda ident, d: d == date and ident not in scope.known)
        errors += [f"news: {e}" for e in errs]
    ssvc_watch: dict[str, dict] = {}
    if (CONFIG.get("vulnrichment") or {}).get("enabled"):
        try:  # 取得に失敗しても、SSVC なしで続ける（続報は次の実行でまた判定する）
            err = annotate_ssvc(all_items)
            ssvc_watch, watch_err = watch_ssvc(date)
            errors += [e for e in (err, watch_err) if e]
        except Exception as e:
            errors.append(f"vulnrichment: {type(e).__name__}: {e}")
            print(f"[warn] vulnrichment failed: {e}", file=sys.stderr)

    WORK.mkdir(exist_ok=True)
    if P.ENABLED:  # 取得に失敗しても、EPSS なしで続ける
        data, err = load_epss(date, args.mode)
        if data:
            P.annotate(all_items, data)
            print(f"[info] epss: {data['score_date']}（{data['model_version']}）{len(data['scores'])}件")
        if err and not data:
            errors.append(err)

    (WORK / "new_items.json").write_text(json.dumps({
        "date": date,
        "mode": args.mode,
        "generated_at": NOW.isoformat(),
        "items": all_items,
        "alerts": alerts,
        "news": news,
        "errors": errors,
        "ssvc_watch": ssvc_watch,
        "jvn_gap": jvn_gap_found,
        "jvn_year_feeds": jvn_year_feeds,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[info] total: {len(all_items)} item(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
