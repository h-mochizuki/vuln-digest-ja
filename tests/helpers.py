"""テスト用の項目（item）・entry・日のデータを作る。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import epss as P  # noqa: E402

# config.json の EPSS の段階（低い順）。段階1・段階2 のしきい値と優先度
LEVEL1, LEVEL2 = P.LEVELS[0], P.LEVELS[1]


def item(ident: str, source: str = "ghsa", cves=None, severity: str | None = "high", products=None,
         vendors=None, kev: bool = False, alert: bool = False, ssvc: str | None = None,
         epss: float | None = None, **extra) -> dict:
    """collect.py が作る形の項目。"""
    ex = dict(extra)
    if kev:
        ex["kev"] = {"cve": (cves or [ident])[0]}
    if alert:
        ex["alerts"] = [{"source": "jpcert", "title": "注意喚起", "url": "https://www.jpcert.or.jp/at/x.html"}]
    if ssvc:
        ex["ssvc"] = {"exploitation": ssvc}
    if epss is not None:
        ex["epss"] = {"cve": (cves or [ident])[0], "score": epss, "percentile": 0.9, "date": "2026-12-01"}
    if vendors is not None:
        ex["vendors"] = vendors
    return {
        "id": ident,
        "source": source,
        "title": f"{ident} title",
        "description": f"{ident} description",
        "severity": severity,
        "cvss": None,
        "cves": list(cves if cves is not None else [ident]),
        "products": list(products or []),
        "published": "2026-12-01",
        "url": f"https://example.com/{ident}",
        "extra": ex,
    }


def entry(*items: dict, key: str | None = None, summary: dict | None = None) -> dict:
    cves = sorted({c for it in items for c in it["cves"]})
    return {"key": key or (cves[0] if cves else items[0]["id"]), "cves": cves, "sources": list(items),
            "summary": summary, "previous": []}


def write_day(data_dir: Path, doc: dict) -> Path:
    path = data_dir / f'{doc["date"]}.json'
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return path
