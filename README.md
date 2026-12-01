# vuln-digest-ja

脆弱性情報の新着を毎日自動で収集し、Claude で日本語に要約して GitHub Pages に公開します。

- **情報源**: CISA KEV（悪用確認済み）／JVN iPedia／GitHub Advisory Database
- **実行**: GitHub Actions で毎日 07:00 JST に実行（手動実行も可能）
- **要約**: Claude Code GitHub Action（Claude サブスクリプションで動作。API の従量課金なし）
- **出力**: GitHub Pages（`docs/`）と構造化データ（`data/YYYY-MM-DD.json`）

## 仕組み

```
collect.py ──▶ prepare.py ──▶ Claude（日本語要約）──▶ render.py ──▶ commit ──▶ GitHub Pages
（新着の収集）  （CVE でまとめる・   work/summaries.json    （data/*.json・
 state/seen.json  続報を判定する）                          docs/ を作る）
```

| ファイル | 役割 |
|---|---|
| `scripts/collect.py` | 3つの情報源から新着を集める（既読は `state/seen.json` で管理）。KEV の全件との照合もここで行う |
| `scripts/prepare.py` | CVE ごとにまとめ、続報を判定し、要約する項目を `work/new_entries.json` に書き出す |
| `prompts/summarize.md` | Claude への要約の指示 |
| `scripts/render.py` | 要約を入れて `data/` と `docs/` を作る。`--rerender` で既存のレポートを作り直す |
| `scripts/entries.py` | まとめ・続報・上限の判定（prepare.py と rebuild.py が共通で使う） |
| `scripts/rebuild.py` | 過去のまとめを作り直す（手元で実行） |
| `.github/workflows/daily-digest.yml` | 毎日 07:00 JST の実行と、Pages への公開 |

- 既読の ID は `state/seen.json` で管理し、新着だけを処理します。初回実行時は直近 `initial_lookback_days` 日分だけを対象にします。
- 要約に失敗した場合は原文のままレポートを出します（既読状態はレポートが出た時点で更新）。
- JVN は CVSS 7.0 以上に絞りますが、**JPCERT/CC が開発者と調整して公開したもの（`JVNDB-xxxx-000xxx`）は CVSS によらず**載せます。国内製品の情報が中心のためです。
- JVN と GitHub Advisory の全項目を **CISA KEV の全件と照合**し、以前から KEV に載っている CVE を含むものには 🚨KEV を付けて、優先度を「高」以上にします。
- 1日に要約するのは `max_entries_per_day` 件（CVE ごとにまとめた後の件数）までです。KEV 掲載と JPCERT/CC 調整分を優先して残し、**超えた分は要約せず、レポート末尾の「上限を超えた項目」に一覧で載せます**（ホームの件数にも「要約なし N」と出ます）。

### CVE ごとのまとめと続報

- KEV・JVN・GitHub Advisory で同じ CVE の情報は、**1つの項目にまとめます**。タイトルは JVN の日本語を優先し、KEV の悪用状況や GitHub Advisory のパッケージ・修正バージョンを合わせて載せます。
- 同じ日の2回目以降の実行で、既に載せた CVE が別の情報源から出てきたら、その項目に情報源を足します（別の項目にはしません）。
- **前の日に載せた CVE** が別の情報源から出てきたら、その日のレポートに「**続報**」として短く載せ、最初に載せた日の項目へリンクします（要約はしません）。KEV への追加（悪用の確認）は、レポートの先頭に「以前に載せた脆弱性で、悪用が確認されました」として出します。
- 一部の CVE だけが以前に載っている場合は、新しい項目として載せ、「一部は以前に掲載」と書いてリンクします。

## 問題があったときの通知

次のような問題があると、**「日次まとめの実行で問題が発生しました」という Issue** を作って知らせます。同じタイトルの Issue が開いていれば、そこにコメントを足します。対応が終わったら Issue を閉じてください。

- 日本語要約が生成されなかった（全件、または一部）。`CLAUDE_CODE_OAUTH_TOKEN` の期限切れや、利用上限に達したことが考えられます。期限切れなら `claude setup-token` で発行し直し、Secret を更新してください。
- 情報源の取得に失敗した

## ページの構成

| ページ | 内容 |
|---|---|
| ホーム（`docs/index.md`） | 直近30日の一覧と、月別アーカイブへのリンク |
| 月別アーカイブ（`docs/archive/YYYY-MM.md`） | その月の日ごとの一覧 |
| 日次レポート（`docs/reports/YYYY-MM-DD.md`） | その日に見つかった脆弱性の日本語要約 |

日次レポートは、次の順に構成しています。

1. 件数（新規・続報・要約なし）
2. 「以前に載せた脆弱性で、悪用が確認されました」（KEV に追加された続報があるときだけ）
3. 今日のポイント（Claude による全体のまとめ）
4. 一覧と詳細（新規の項目。優先度の順）
5. 続報
6. 上限を超えた項目（要約なし）

### 日付の扱い

- 毎日の実行では、レポートの日付は**このシステムが見つけた日**（実行した日）です。07:00 に実行するので、前日の午後から当日の朝までに公開されたものが当日のレポートに入ります。
- 「過去のまとめを作り直す」で作った期間（2026-11-01〜12-01）は、KEV の追加日・JVN と GitHub Advisory の公開日（日本時間）で振り分けています。
- 同じ日に何度実行しても、その日のレポートは1つです。新しく見つかった分が追加され、すでに載っている項目の要約は変わりません。

### 表の並べ替え

- 日次レポートの一覧は、優先度（緊急 → 高 → 中 → 低）の順に並べています。
- どのページの表も、**見出しをクリックするとその列で並べ替え**られます（もう一度クリックで逆順）。優先度は緊急→低の順、CVE 番号・CVSS・件数は数値の大小で並べ、値のないものはどちらの向きでも最後に置きます。
- 表示を変えたときなど、すでにあるレポートを要約し直さずに作り直すには `python3 scripts/render.py --rerender` を実行します。

### 新着が0件の日

- 日次レポートは作りません。ホームと月別アーカイブには、**リンクなしで件数0の行**を出します。
- 取得に失敗した情報源があった日は、件数の欄に「⚠️ 一部の情報源を取得できず」と表示します。
- 0件の日にあとから新着が見つかった場合（手動実行など）は、その時点で日次レポートを作り、一覧の日付もリンクに変わります。
- `data/YYYY-MM-DD.json` は0件の日も作ります。一覧の行を出すためと、同じ日の2回目以降の実行で使うためです。

## 設定（`config.json`）

| 項目 | 説明 |
|---|---|
| `initial_lookback_days` | 初回実行時にさかのぼる日数 |
| `max_entries_per_day` | 1日に要約する最大件数（CVE ごとにまとめた後の件数。超えた分は要約なしでレポート末尾に一覧表示） |
| `sources.jvn.min_cvss` | JVN の対象にする CVSS スコアの下限（JVN は件数が多いため） |
| `sources.jvn.always_include_jpcert` | JPCERT/CC 調整分（`JVNDB-xxxx-000xxx`）を CVSS によらず含めるか（既定: `true`） |
| `sources.ghsa.severities` | GitHub Advisory の対象にする深刻度 |

### 条件を変えたあとに拾い直す

収集では、対象外として除外した項目も既読として `state/seen.json` に記録します。そのため、`min_cvss` を下げるなどして条件を広げても、**すでに除外された項目は自動では載りません**。載せたい場合は、その ID を既読から外してから実行します。

1. 拾い直す ID を `state/seen.json` から削除します。次の例では、JVN の JPCERT/CC 調整分（`-000` 番台）のうち、今の RSS に載っているものだけを外します。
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
2. `git diff state/seen.json` で、消した ID の行だけが削除されていることを確かめ、コミットして push します。
3. Actions タブで `Daily vulnerability digest` を手動実行します。拾い直した項目は、**実行した日**のレポートに追加されます。

拾い直せる範囲は、情報源ごとに次のとおりです。

| 情報源 | 拾い直せる範囲 |
|---|---|
| JVN iPedia | RSS（`jvndb_new.rdf`）に今載っているもの（新しい順に約500件、数日分） |
| CISA KEV | 全件（毎回すべてを取得しているため） |
| GitHub Advisory | 前回の実行の1日前以降に公開されたものだけ |

それより古いものを載せたい場合は、次の「過去のまとめを作り直す」で、その期間を作り直してください。

## 過去のまとめを作り直す

期間を指定して、公開日・追加日ごとにまとめを作り直せます。手元（WSL など）で実行し、要約には手元の `claude` コマンド（Claude サブスクリプション）を使います。

```bash
# 要約せずに構成だけ確かめる（数秒）
python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01 --no-claude

# 作り直す（期間内の既存のデータとレポートは消えます）
python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01

# 途中で止まったら、作り直し済みの日を飛ばして続きから
python3 scripts/rebuild.py --from 2026-11-01 --to 2026-12-01 --resume
```

- 取得元: KEV は全件（追加日で絞る）、GitHub Advisory は API（公開日で絞る）、JVN は年ごとの RSS（`jvndb_YYYY.rdf`、100MB 前後）と新着 RSS を合わせて使います。年ごとの RSS は毎日は更新されず、直近数日分が入っていないことがあるため、新着 RSS で補っています（JVN の期間指定の API〈MyJVN API〉は、2026-12 時点で 404 を返すため使っていません）。
- 古い日から順に作るので、別の日に載せた CVE は続報になります。
- 最後に、取得した ID を `state/seen.json` に記録します。翌朝の定期実行で、同じものが新着や続報として出ないようにするためです。
- 要約は1日ずつ行います（80件で約2〜3分）。1か月分で40〜50分ほどかかり、Claude の利用枠を使います。利用枠が心配なときは、`--from` と `--to` を10日ずつなどに区切って、古い期間から順に実行してください。
- 要約に失敗した日（利用上限など）があると、その日を未完了のまま残して中断します（終了コード `2`）。時間をおいて `--resume` で続きから実行してください。既読の記録は、最後まで終わったときに更新します。
- 終わったら `git diff --stat` で変更を確かめ、`data` `docs` `state` をコミットして push してください。Pages は次の実行（定期実行か手動実行）で更新されます。

## データの形式（`data/YYYY-MM-DD.json`）

[vuln-check-local](https://github.com/h-mochizuki/vuln-check-local) などから使うための、日ごとのデータです（`version: 2`）。

| キー | 内容 |
|---|---|
| `entries` | 新規の項目（CVE ごと）。`key`・`cves`・`sources`（各情報源の元の情報）・`summary`（日本語の要約と優先度）・`previous`（一部が以前に載っている場合の参照） |
| `followups` | 続報。`item`（新しく出た情報源の情報）と `original`（最初に載せた日と項目） |
| `overflow_entries` | 上限を超えた項目（要約なし） |
| `items` / `overflow_items` | 上の3つを、情報源ごとの1件ずつに展開したもの（各件に要約と優先度を付けている）。照合に使う場合はこちらが簡単です |
| `overview` / `errors` | 今日のポイント／取得に失敗した情報源 |

## セットアップ

1. Claude サブスクリプションのトークンを発行し、Secret に登録します。
   ```bash
   claude setup-token                       # 表示されたトークンをコピー
   gh secret set CLAUDE_CODE_OAUTH_TOKEN    # 貼り付けて Enter
   ```
2. GitHub Pages のソースを「GitHub Actions」にします（Settings → Pages → Source）。
3. Actions タブで `Daily vulnerability digest` を手動実行（Run workflow）して動作を確認します。

## ローカル実行

```bash
python3 scripts/collect.py
python3 scripts/prepare.py
claude -p "prompts/summarize.md を読み、その指示に従って work/new_entries.json を要約し work/summaries.json に書き出してください。" --allowedTools "Read,Write"
python3 scripts/render.py
```

## 自分の環境への影響確認

環境の情報はリポジトリに置かず、各環境のローカルで照合します。照合には [vuln-check-local](https://github.com/h-mochizuki/vuln-check-local) を使います。

```bash
curl -sSL https://raw.githubusercontent.com/h-mochizuki/vuln-check-local/main/vuln_check.py | python3 - ~/projects
```
