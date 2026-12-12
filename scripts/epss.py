"""EPSS（今後30日以内に悪用される確率の推定値）の取得と判定。

- FIRST が毎日公開する全 CVE のスコア（CSV.gz、約3MB）を1回だけ取得して使う
- 段階（config.json の epss.levels）: スコアがしきい値以上なら、その段階の優先度を下限にする
- 以前に載せた項目の EPSS が上の段階に上がったら「続報」にし、元の日の項目にも追記する
  （同じ段階では繰り返さない。下がったときは通知しない）
- 標準ライブラリのみで動作する。
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
from pathlib import Path

import net as N  # scripts/ の中のモジュール（呼び出し側が scripts/ を sys.path に入れている）

ROOT = Path(__file__).resolve().parent.parent
CFG = json.loads((ROOT / "config.json").read_text(encoding="utf-8")).get("epss") or {}
ENABLED = bool(CFG.get("enabled", False))
LEVELS = sorted(CFG.get("levels") or [], key=lambda x: x["min"])  # 段階1, 2, …
WATCH_DAYS = int(CFG.get("watch_days", 180))
UA = "vuln-digest-ja/1.0"


def download(url: str, dest: Path) -> None:
    """一時的な失敗は再試行する（net.py）。まだ公開されていない日付（404）はすぐに例外を投げる。"""
    body, _ = N.get(url, {"User-Agent": UA}, timeout=120)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(body)


def load(path: Path) -> dict:
    """CSV.gz を読み、{model_version, score_date, scores: {CVE: (score, percentile)}} を返す。"""
    text = gzip.decompress(path.read_bytes()).decode("utf-8")
    first, _, rest = text.partition("\n")
    meta = dict(re.findall(r"(\w+):([^,]+)", first.lstrip("#")))
    scores = {}
    for row in csv.DictReader(io.StringIO(rest)):
        try:
            scores[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
        except (KeyError, ValueError):
            continue
    return {"model_version": meta.get("model_version"), "score_date": (meta.get("score_date") or "")[:10],
            "scores": scores}


def level(score: float | None) -> int:
    """段階（0 = しきい値未満）。"""
    return sum(1 for lv in LEVELS if score is not None and score >= lv["min"])


def level_priority(lv: int) -> str | None:
    """段階に対応する優先度の下限。"""
    return LEVELS[lv - 1]["priority"] if lv > 0 else None


def best(cves: list[str], data: dict) -> dict | None:
    """CVE の中で EPSS が最も高いものの情報（extra.epss の形）。"""
    hits = [(data["scores"][c], c) for c in cves or [] if c in data["scores"]]
    if not hits:
        return None
    (score, pct), cve = max(hits)
    return {"cve": cve, "score": score, "percentile": pct, "date": data["score_date"]}


def annotate(items: list[dict], data: dict | None) -> None:
    """各項目に extra.epss を付ける（EPSS がまだない CVE には付けない）。"""
    if not data:
        return
    for it in items:
        e = best(it.get("cves") or [], data)
        if e:
            it.setdefault("extra", {})["epss"] = e


def fmt(e: dict | None) -> str:
    """表示用: 「12.3%（上位 3%）」。"""
    if not e:
        return "-"
    top = max(0.0, (1 - e["percentile"]) * 100)
    top_s = f"{top:.0f}%" if top >= 1 else ("1%未満" if top > 0 else "0%")
    return f'{e["score"] * 100:.1f}%（上位 {top_s}）'
