#!/usr/bin/env python3
"""指定した期間のまとめを、公開日・追加日ごとに作り直す（WSL などのローカルで実行する）。

  python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01            # 作り直す（期間内の既存分は消える）
  python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01 --resume   # 途中で止まった続きから
  python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01 --no-claude  # 要約せずに構成だけ確かめる

- KEV は追加日、JVN は公開日（年ごとの RSS）、GitHub Advisory は公開日で、日本時間の日付に振り分ける
- 古い日から順に作るので、別の日に載せた CVE は「続報」になる
- EPSS は、毎朝の定期実行と同じく前日の日付のスコア（過去分の CSV）を使う。以前に載せた項目の EPSS が
  上の段階に上がった日は続報にし、元の日の項目にも書き足す（作り直す期間の分は、作り直す前に消す）。
  期間より後の日に出した続報は、作り直した項目に書き足し直す
- 国内の注意喚起は RSS に残っている直近の分だけを照合する（古い期間には付かない）。SSVC は今の評価を使う。
  今の評価では「いつ付いたか」が分からないので、SSVC の続報は新しく作らず、期間より前の日の項目への続報だけを残す
- 要約は手元の claude コマンド（Claude サブスクリプション）で1日ずつ行う
- 終了日の既定は前日（今日の分は、翌朝の定期実行が確定する）。作り直した日までの速報（state/today.json）は消す
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import date as Date, datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect as C  # noqa: E402
import entries as E  # noqa: E402
import epss as P  # noqa: E402
import render as R  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "work"
CACHE = WORK / "rebuild"
JST = timezone(timedelta(hours=9))
PROMPT = ("prompts/summarize.md を読み、その指示に従って work/new_entries.json の内容を日本語で要約し、"
          "結果を work/summaries.json に書き出してください。")
JVN_YEAR_URL = C.CONFIG["sources"]["jvn"]["year_url"]


def jst_date(dt: datetime | None) -> str | None:
    return dt.astimezone(JST).date().isoformat() if dt else None


def fetch_kev(start: str, end: str) -> list[dict]:
    body, _ = C.http_get(C.CONFIG["sources"]["kev"]["url"])
    items = []
    for v in json.loads(body).get("vulnerabilities", []):
        C.KEV_CATALOG[v["cveID"]] = C.kev_catalog_entry(v)
        if start <= v.get("dateAdded", "") <= end:
            it = C.kev_item(v)
            it["_date"] = v["dateAdded"]
            items.append(it)
    print(f"[info] KEV: {len(items)}件")
    return items


def jvn_years(start: str, end: str) -> range:
    """読む年ごとの RSS の年。RSS は ID の年で分かれていて、前年・前々年の ID が後から公開されることがあるので、
    2年前の分から読む（2026年11〜12月には JVNDB-2024-… と JVNDB-2025-… が公開されていた）。"""
    return range(int(start[:4]) - 2, int(end[:4]) + 1)


def fetch_jvn(start: str, end: str) -> list[dict]:
    """年ごとの RSS と、今の新着 RSS（直近約500件）を合わせて読む。

    年ごとの RSS は毎日は更新されず、直近数日分が入っていないことがあるため、新着 RSS で補う。
    """
    cfg = C.CONFIG["sources"]["jvn"]
    CACHE.mkdir(parents=True, exist_ok=True)
    feeds = []
    for year in jvn_years(start, end):
        path = CACHE / f"jvndb_{year}.rdf"
        if not path.exists() or time.time() - path.stat().st_mtime > 6 * 3600:
            print(f"[info] JVN {year} 年分の RSS を取得しています（100MB 前後）…")
            path.write_bytes(C.http_get(JVN_YEAR_URL.format(year=year))[0])
        feeds.append(path)
    recent = CACHE / "jvndb_new.rdf"
    recent.write_bytes(C.http_get(cfg["url"])[0])
    feeds.append(recent)

    items: dict[str, dict] = {}
    found: set[str] = set()
    latest = {}
    item_tag = f'{{{C.NS["rss"]}}}item'
    for path in feeds:
        for _, el in ET.iterparse(path, events=("end",)):
            if el.tag != item_tag:
                continue
            ident = el.findtext("sec:identifier", default="", namespaces=C.NS).strip()
            issued = C.parse_dt(el.findtext("dcterms:issued", namespaces=C.NS))
            d = jst_date(issued)
            if d:
                latest[path.name] = max(latest.get(path.name, d), d)
            if ident and d and start <= d <= end and ident not in found:
                found.add(ident)
                it = C.jvn_item(el, cfg, ident, issued)
                if it:
                    it["_date"] = d
                    items[ident] = it
            el.clear()
    print(f"[info] JVN: 期間内 {len(found)}件のうち対象 {len(items)}件（各 RSS の最新の公開日: "
          + "、".join(f"{k} {v}" for k, v in latest.items()) + "）")
    return list(items.values())


def fetch_ghsa(start: str, end: str) -> list[dict]:
    since = datetime.fromisoformat(start).replace(tzinfo=JST).astimezone(timezone.utc)
    items = []
    for sev in C.CONFIG["sources"]["ghsa"]["severities"]:
        for a in C.ghsa_query(sev, f">={since.strftime('%Y-%m-%dT%H:%M:%SZ')}"):
            d = jst_date(C.parse_dt(a.get("published_at")))
            if a.get("withdrawn_at") or not d or d > end:
                continue
            it = C.ghsa_item(a)
            it["_date"] = d
            items.append(it)
    print(f"[info] GitHub Advisory: {len(items)}件")
    return items


def load_epss(day: str) -> dict | None:
    """day の朝の定期実行で使うはずだった EPSS（前日の日付のスコア）を読む。"""
    if not P.ENABLED:
        return None
    prev = (Date.fromisoformat(day) - timedelta(days=1)).isoformat()
    path = CACHE / "epss" / f"epss_scores-{prev}.csv.gz"
    try:
        if not path.exists():
            P.download(P.CFG["archive_url"].format(date=prev), path)
        return P.load(path)
    except Exception as e:
        path.unlink(missing_ok=True)
        print(f"[warn] {day}: EPSS（{prev}）を取得できませんでした: {e}", file=sys.stderr)
        return None


def reapply_later_updates(data_dir: Path, start: str, end: str) -> list[str]:
    """end より後の日に出した続報（KEV・SSVC・EPSS）を、作り直した日（start〜end）の項目に書き足し直す。書き換えた日付を返す。

    続報は後の日のデータに残っているが、元の日の項目への書き足しは、作り直すと消えるため。
    """
    changed: set[str] = set()
    for path in sorted(data_dir.glob("*.json")):
        if path.stem <= end:
            continue
        doc = json.loads(path.read_text(encoding="utf-8"))
        followups = [f for f in doc.get("followups") or [] if start <= f["original"]["date"] <= end]
        if followups:
            changed.update(E.apply_followup_updates({"date": doc["date"], "followups": followups}, data_dir))
    return sorted(changed)


def save_ssvc_followups(data_dir: Path, days: list[str], path: Path) -> None:
    """作り直す日にある SSVC の続報のうち、期間より前の日の項目へのものを path に控える（--resume でも使う）。

    期間内の項目は、作り直すと今の SSVC が付くので、続報は要らない。
    """
    keep = {}
    for day in days:
        doc = R.load_json(data_dir / f"{day}.json") if (data_dir / f"{day}.json").exists() else None
        found = [f for f in (doc or {}).get("followups") or []
                 if f["item"]["source"] == "ssvc" and f["original"]["date"] < days[0]]
        if found:
            keep[day] = found
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(keep, ensure_ascii=False), encoding="utf-8")


def worktree_snapshot() -> str:
    """作業ツリーの状態（変更・未追跡・無視されたファイルの一覧と、追跡中のファイルの差分）。work/ は除く。"""
    def git(*args: str) -> str:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    status = [line for line in git("status", "--porcelain=v1", "--untracked-files=all", "--ignored").splitlines()
              if not line[3:].startswith("work/")]
    return "\n".join(status) + "\n" + git("diff", "HEAD", "--binary")


class TamperedError(RuntimeError):
    pass


def summarize(model: str) -> dict | None:
    out = WORK / "summaries.json"
    for attempt in (1, 2):
        out.unlink(missing_ok=True)
        # 要約の材料は外部の文章なので、Claude が work/ 以外を書き換えていないかを前後で確かめる
        before = worktree_snapshot()
        res = subprocess.run(["claude", "-p", PROMPT, "--model", model, "--max-turns", "15",
                              "--allowedTools", "Read,Write"], cwd=ROOT, capture_output=True, text=True, timeout=1800)
        if worktree_snapshot() != before:
            raise TamperedError("要約の実行中に work/ 以外のファイルが変わりました。"
                                "`git status` と `git diff` で中身を確かめてから作り直しを再開してください。")
        summaries = R.load_json(out) if out.exists() else None
        if summaries:
            return summaries
        print(f"[warn] 要約に失敗しました（{attempt}回目）: {(res.stderr or res.stdout)[-300:]}", file=sys.stderr)
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from", dest="start", required=True, help="開始日（YYYY-MM-DD、日本時間）")
    ap.add_argument("--to", dest="end", default=(datetime.now(JST).date() - timedelta(days=1)).isoformat(),
                    help="終了日（既定: 前日）")
    ap.add_argument("--resume", action="store_true", help="作り直し済みの日を飛ばして続きから")
    ap.add_argument("--no-claude", action="store_true", help="要約せずに構成だけ作る（確認用）")
    ap.add_argument("--model", default="claude-sonnet-5-5")
    args = ap.parse_args()
    if not args.no_claude and not shutil.which("claude"):
        print("[error] claude コマンドが見つかりません", file=sys.stderr)
        return 1

    days = []
    d = Date.fromisoformat(args.start)
    while d <= Date.fromisoformat(args.end):
        days.append(d.isoformat())
        d += timedelta(days=1)

    items = fetch_kev(args.start, args.end) + fetch_jvn(args.start, args.end) + fetch_ghsa(args.start, args.end)
    C.annotate_kev([i for i in items if i["source"] != "kev"])
    alerts_by_day: dict[str, list[dict]] = {}
    acfg = C.CONFIG.get("alerts") or {}
    if acfg.get("enabled"):  # RSS にある分（直近のもの）だけ。期間内のものは、その日の注意喚起の欄にも載せる
        alerts, errs = C.collect_alerts(acfg, lambda ident, d: True)
        for e in errs:
            print(f"[warn] {e}", file=sys.stderr)
        C.annotate_alerts(items)
        for a in alerts:
            if a["date"] and args.start <= a["date"] <= args.end:
                alerts_by_day.setdefault(a["date"], []).append(a)
    news_by_day: dict[str, list[dict]] = {}
    ncfg = C.CONFIG.get("news") or {}
    if ncfg.get("enabled"):  # 注意喚起と同じく、RSS にある分（直近のもの）だけ
        news, errs = C.collect_news(ncfg, lambda ident, d: args.start <= d <= args.end)
        for e in errs:
            print(f"[warn] news: {e}", file=sys.stderr)
        for a in news:
            news_by_day.setdefault(a["date"], []).append(a)
    if (C.CONFIG.get("vulnrichment") or {}).get("enabled"):
        err = C.annotate_ssvc(items)
        if err:
            print(f"[warn] {err}", file=sys.stderr)
    by_day: dict[str, list[dict]] = {}
    for it in items:
        by_day.setdefault(it.pop("_date"), []).append(it)

    ssvc_path = CACHE / "ssvc_followups.json"
    if not args.resume:  # 期間内の既存分を消してから作る
        save_ssvc_followups(R.DATA, days, ssvc_path)
        for day in days:
            for p in (R.DATA / f"{day}.json", R.REPORTS / f"{day}.md"):
                p.unlink(missing_ok=True)
        for d in E.remove_updates_since(R.DATA, args.start, args.end):  # 作り直す期間に出した続報の書き足しを、元の日から消す
            R.rerender_day(d)

    ssvc_followups = (R.load_json(ssvc_path) if ssvc_path.exists() else None) or {}
    reported = E.reported_index(R.DATA, args.start)
    WORK.mkdir(exist_ok=True)
    stopped = False
    for day in days:
        path = R.DATA / f"{day}.json"
        existing = R.load_json(path) if args.resume and path.exists() else None
        if existing and existing.get("rebuilt"):
            E.add_to_index(reported, existing)
            print(f"[info] {day}: 作り直し済みのため飛ばします")
            continue
        epss = load_epss(day)
        P.annotate(by_day.get(day, []), epss)
        doc, todo = E.build_day(day, by_day.get(day, []), None, reported, R.MAX_ENTRIES,
                                R.CONFIG.get("max_summaries_per_day"), R.CONFIG.get("grouping"))
        E.add_alerts(doc, alerts_by_day.get(day, []), reported)
        E.add_news(doc, news_by_day.get(day, []))
        doc["followups"] += ssvc_followups.get(day, [])
        n_epss = E.add_epss_followups(doc, R.DATA, epss)
        doc["rebuilt"] = True
        doc["_new_errors"] = [] if epss or not P.ENABLED else [f"epss: {day} の前日分を取得できませんでした"]
        doc["errors"] = list(doc["_new_errors"])
        if n_epss:
            print(f"[info] {day}: EPSS の続報 {n_epss}件")
        summaries = None
        needs_claude = bool(todo) or E.news_pending(doc)
        if needs_claude and not args.no_claude:
            news = E.claude_news_input(doc, news_by_day.get(day, [])) if E.news_pending(doc) else []
            (WORK / "new_entries.json").write_text(
                json.dumps({"date": day, "entries": E.claude_input(todo), "groups": E.pending_groups(doc),
                            "news": news}, ensure_ascii=False, indent=2), encoding="utf-8")
            started = time.time()
            try:
                summaries = summarize(args.model)
            except TamperedError as e:
                print(f"[error] {day}: {e}", file=sys.stderr)
                return 2
            print(f"[info] {day}: {len(todo)}件・ニュース {len(news)}件を要約（{time.time() - started:.0f}秒）")
        doc, problems = R.finalize_day(doc, summaries)
        for p in problems:
            print(f"[warn] {day}: {p}", file=sys.stderr)
        if needs_claude and not args.no_claude and summaries is None:
            # 利用上限などで要約できなかった。この日は未完了のまま残し、--resume で続きから作り直す
            doc["rebuilt"] = False
            path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"[error] {day} の要約に失敗したため中断します。時間をおいて --resume で続きから実行してください。",
                  file=sys.stderr)
            stopped = True
            break
        E.add_to_index(reported, doc)

    if not stopped:
        for d in reapply_later_updates(R.DATA, args.start, args.end):
            R.rerender_day(d)
            print(f"[info] 期間より後に出した続報を {d} の項目に書き足し直しました")
        R.clear_flash(args.end)
    R.render_site()
    return 2 if stopped else 0  # 2: 要約に失敗して中断した（--resume で続きから）


if __name__ == "__main__":
    sys.exit(main())
