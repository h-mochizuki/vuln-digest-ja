# 運用ガイド

## 問題があったときの通知

実行で問題があると、Issue「日次まとめの実行で問題が発生しました」を作ります（開いていればコメントを足します）。対応が終わったら Issue を閉じてください。

| 問題 | 対応 |
|---|---|
| 日本語要約が生成されなかった | `CLAUDE_CODE_OAUTH_TOKEN` の期限切れなら、`claude setup-token` で発行し直して Secret を更新する。利用上限なら時間をおく |
| EPSS の取得に失敗した | その日は EPSS なしでレポートを出す。EPSS の続報は翌日以降の実行で、まとめて判定される |
| 情報源の取得に失敗した | 失敗した情報源の既読は更新しないので、次の実行で取り直す。ただし GitHub Advisory は前回の実行の1日前以降しか見ないため、失敗が2日以上続いたら「拾い直す」の範囲を確かめる |

## ローカル実行

```bash
python3 scripts/collect.py
python3 scripts/prepare.py
claude -p "prompts/summarize.md を読み、その指示に従って work/new_entries.json を要約し work/summaries.json に書き出してください。" --allowedTools "Read,Write"
python3 scripts/render.py
```

表示だけを変えたときは、要約し直さずに `python3 scripts/render.py --rerender` で既存のレポートを作り直せます。

## 条件を変えたあとに拾い直す

対象外にした項目も既読として記録しているので、`min_cvss` を下げるなどして条件を広げても、すでに除外した項目は載りません。載せたいときは、その ID を既読から外して実行します。

1. `state/seen.json` から ID を削除します。例: JVN の JPCERT/CC 調整分のうち、今の RSS に載っているもの。
   ```bash
   curl -s -o /tmp/jvndb_new.rdf https://jvndb.jvn.jp/ja/rss/jvndb_new.rdf
   python3 - /tmp/jvndb_new.rdf <<'EOF'
   import json, re, sys, xml.etree.ElementTree as ET
   NS = {"rss": "http://purl.org/rss/1.0/", "sec": "http://jvn.jp/rss/mod_sec/"}
   in_rss = {it.findtext("sec:identifier", namespaces=NS)
             for it in ET.parse(sys.argv[1]).getroot().findall("rss:item", NS)}
   path = "state/seen.json"
   state = json.load(open(path, encoding="utf-8"))
   seen = state["seen"]["jvn"]
   targets = sorted(k for k in seen if re.search(r"-000\d+$", k) and k in in_rss)  # 条件はここを変える
   for k in targets:
       del seen[k]
   # collect.py と同じ書式で保存する（差分を削除した行だけにするため）
   json.dump(state, open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)
   print("removed", len(targets), targets)
   EOF
   ```
2. `git diff state/seen.json` で削除した行だけが変わっていることを確かめ、コミットして push します。
3. `Daily vulnerability digest` を手動実行します。拾い直した項目は実行した日のレポートに入ります。

拾い直せるのは次の範囲です。これより古いものは「過去のまとめを作り直す」を使ってください。

| 情報源 | 拾い直せる範囲 |
|---|---|
| JVN iPedia | 新着 RSS に今載っているもの（約500件、数日分） |
| CISA KEV | 全件 |
| GitHub Advisory | 前回の実行の1日前以降に公開されたもの |

## 過去のまとめを作り直す

期間を指定して、公開日・追加日ごとにまとめを作り直します。手元で実行し、要約には手元の `claude` コマンドを使います。

```bash
# 要約せずに構成だけ確かめる（数秒）
python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01 --no-claude

# 作り直す（期間内の既存のデータとレポートは消えます）
python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01

# 途中で止まったら続きから
python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01 --resume
```

- EPSS は、日ごとに前日の日付のスコア（過去分の CSV。`work/rebuild/epss/` に保存）を使います。作り直す期間に出した EPSS の続報は、作り直す前に元の日から消し、作り直しの中で出し直します。
- 1か月分で40〜50分ほどかかり、Claude の利用枠を使います。心配なときは10日ずつなどに区切り、古い期間から順に実行してください。
- 要約に失敗した日があると中断します（終了コード `2`）。時間をおいて `--resume` で続けてください。
- 最後まで終わると、取得した ID を `state/seen.json` に記録します（翌朝の実行で同じものが出ないようにするため）。
- 終わったら `data` `docs` `state` をコミットして push します。Pages は次の実行で更新されます。
- JVN は年ごとの RSS（`jvndb_YYYY.rdf`、100MB 前後）と新着 RSS を合わせて使います。MyJVN API は 2026-12 時点で 404 を返すため使っていません。
