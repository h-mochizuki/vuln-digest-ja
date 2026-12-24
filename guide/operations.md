# 運用ガイド

## 問題があったときの通知

実行で問題があると、Issue「日次まとめの実行で問題が発生しました」を作ります（開いていればコメントを足します）。対応が終わったら Issue を閉じてください。

情報源・EPSS・CISA Vulnrichment の取得は、一時的な失敗（接続エラー・タイムアウト・5xx・429）なら、5秒・15秒おいて最大3回まで試します（`scripts/net.py`）。Issue になるのは、3回とも失敗したときと、404 など再試行しても変わらない失敗のときです。再試行したことは、実行ログに `[warn] 取得に失敗しました（1/3回目…）` と出ます。

| 問題 | 対応 |
|---|---|
| 日本語要約が生成されなかった | `CLAUDE_CODE_OAUTH_TOKEN` の期限切れなら、`claude setup-token` で発行し直して Secret を更新する。利用上限なら時間をおく |
| EPSS の取得に失敗した | その日は EPSS なしでレポートを出す。EPSS の続報は翌日以降の実行で、まとめて判定される |
| JVN の項目が欠けている可能性がある（`jvn: 新着 RSS（500件）に … より前の分がなく`） | 公開が多く、新着 RSS（約500件）から対象日の早い時間の分が押し出された。取得は成功しているので、実行し直しても入らない。年ごとの RSS（週1回、日曜の朝に更新されるとみられる）にその日の分が入ってから、「過去のまとめを作り直す」でその日を作り直す |
| 情報源の取得に失敗した | `date` にその日を指定して手動で確定し直す。翌朝以降の実行でも、`late_days` 日以内のものは遅れて出てきたものとして拾われる |

## 手動実行

Actions タブで `Daily vulnerability digest` を手動実行します（同じワークフローなので、毎朝の実行と重なっても順番に動きます）。

| 入力 | 動き |
|---|---|
| `mode: daily`（`date` は空） | 前日分を確定し直す（毎朝の実行と同じ） |
| `mode: daily`・`date: YYYY-MM-DD` | 指定した日を確定し直す。前日より古い日を指定すると、その後の日の続報と食い違うことがあるので、数日分をまとめて直すときは「過去のまとめを作り直す」を使う |
| `mode: today` | 今日の 0:00 から今までの速報を作る（暫定。`data/` には書かない）。実行のたびに増えた項目を要約するので、Claude の利用枠を使う |

## ローカル実行

```bash
python3 scripts/collect.py                  # 前日分（--date YYYY-MM-DD で日を指定、--mode today で速報）
python3 scripts/prepare.py
claude -p "prompts/summarize.md を読み、その指示に従って work/new_entries.json を要約し work/summaries.json に書き出してください。" --allowedTools "Read,Write"
python3 scripts/render.py
```

表示だけを変えたときは、要約し直さずに `python3 scripts/render.py --rerender` で既存のレポートを作り直せます（照合用の `items` / `overflow_items` も今の決め方で作り直し、変わった日のデータは書き直します）。

## テスト

```bash
python3 -m unittest discover -s tests
```

通信も Claude も使わず、数秒で終わります。PR では `Check` が同じテストを実行します。対象は、優先度の判定、CVE ごとのまとめ方・続報・上限・グループ、要約の受け取り、EPSS の続報、情報源のデータの変換、表示のエスケープです。

- EPSS のしきい値などは `config.json` から読むので、設定を変えてもテストは書き換えずに済みます。
- 優先度の判定を変えたら、`python3 scripts/render.py --rerender` で過去のデータの `items` / `overflow_items` の `priority` も作り直してください。vuln-check-local はこの値をそのまま使うので、判定を合わせる必要はありません。

## 条件を変えたあとに拾い直す

既読の記録は持たないので、`min_cvss` を下げるなどして条件を広げると、次の実行から対象日の分に反映されます。
対象日より前でも `late_days` 日以内（既定7日）の日付のものは、まだどの日にも載っていなければ、遅れて出てきたものとして対象日に入ります。
それより古いもの、または元の日付の日に入れたいものは「過去のまとめを作り直す」を使ってください。

## 過去のまとめを作り直す

期間を指定して、公開日・追加日ごとにまとめを作り直します。手元で実行し、要約には手元の `claude` コマンドを使います。
取得元に残っていないものは作り直すと消えるので、先に複製で試して比べてください。その手順は Skill `rebuild-digest`（`.claude/skills/rebuild-digest/SKILL.md`）にあり、Claude Code に「11月分を作り直して」のように頼むと使われます。

```bash
# 要約せずに構成だけ確かめる（数秒）
python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01 --no-claude

# 作り直す（期間内の既存のデータとレポートは消えます）
python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01

# 途中で止まったら続きから
python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01 --resume
```

- EPSS は、日ごとに前日の日付のスコア（過去分の CSV。`work/rebuild/epss/` に保存）を使います。作り直す期間に出した EPSS の続報は、作り直す前に元の日から消し、作り直しの中で出し直します。期間より後の日に出した続報は、作り直した項目に書き足し直します。
- 1か月分で40〜50分ほどかかり、Claude の利用枠を使います。心配なときは10日ずつなどに区切り、古い期間から順に実行してください。
- 要約に失敗した日があると中断します（終了コード `2`）。時間をおいて `--resume` で続けてください。
- 終了日を省くと前日までを作り直します（今日の分は翌朝の実行が確定します）。作り直した日までの速報は消します。
- 終わったら `data` `docs` `state` をコミットして push します。Pages は次の実行で更新されます。
- JVN は年ごとの RSS（`jvndb_YYYY.rdf`、1年分で100MB 前後。前年・前々年の ID で公開されるものがあるので2年前の分から）と新着 RSS を合わせて使います。年ごとの RSS は週1回ほど（2026-12 時点では日曜の朝とみられる）しか更新されず、新着 RSS は約500件しかないので、直近の数日は作り直すと欠けることがあります。実行時に出る「各 RSS の最新の公開日」を確かめ、直近の日は期間に入れないでください。MyJVN API は 2026-12 時点で 404 を返すため使っていません。

## Actions の更新（Dependabot）

ワークフローで使う Actions は、タグではなく commit SHA で固定しています（タグは後から別の commit に付け替えられるため）。`# v6.1.0` のように、行の末尾に版を書いています。

更新は Dependabot が毎週月曜に1つの PR にまとめて出します。公開から7日たっていない版は待ちます。PR が来たら、次を確かめてからマージしてください。

- PR のチェック（ワークフロー `Check`）が通っているか。actionlint でワークフローの書き方を確かめ、要約なしで収集から Pages のビルドまで同じ Actions で動かします（Claude は使いません。push も公開もしません）
- 変わるのは `uses:` の SHA と末尾の版だけか
- メジャー版が上がるもの（`v6` → `v7` など）は、リリースノートで入力や権限の変更がないか

`Check` で確かめられないのは `claude-code-action` と `deploy-pages` だけです。これらはマージ後の毎朝の定時実行で確かめます。要約に失敗しても原文で公開され、Issue で知らせるので、失敗したら PR を Revert してください。

actionlint の版を上げるときは、`check.yml` の `ACTIONLINT_VERSION` と `ACTIONLINT_SHA256` を一緒に変えます（SHA256 は `gh api repos/rhysd/actionlint/releases/tags/v<版> --jq '.assets[]|select(.name|endswith("linux_amd64.tar.gz"))|.digest'`）。

手で版を上げるときも SHA で書きます。SHA は `git ls-remote --tags https://github.com/<owner>/<repo>.git` で確かめられます（`^{}` の付いた行が commit です）。
