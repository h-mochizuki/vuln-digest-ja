# vuln-digest-ja

脆弱性情報の新着を毎日集め、Claude で日本語に要約して GitHub Pages に公開します。

- **情報源**: CISA KEV（悪用確認済み）／JVN iPedia／GitHub Advisory Database。補助に EPSS、CISA Vulnrichment（SSVC）、JPCERT/CC・IPA の注意喚起。別の欄に、セキュリティ全般のインシデント・ニュース（ITmedia NEWS・Security NEXT・BleepingComputer・The Hacker News）
- **実行**: GitHub Actions で毎日 07:00 JST（手動実行も可）
- **要約**: Claude Code GitHub Action（Claude サブスクリプションで動作。API の従量課金なし）
- **出力**: GitHub Pages（`docs/`）と日ごとのデータ（`data/YYYY-MM-DD.json`）

CVE.org（CVE List）の新着は情報源にしていません。1日に数百件と多いうえ、公開された時点では CVSS が付いていないものが多く、深刻度で絞り込めないためです。また、英語の情報しかないので、JVN より先に載せると、後から JVN に出た日本語の情報が続報に回ってしまいます。このため、GitHub Advisory や KEV に載らない製品（国内ベンダーの製品など）は、JVN iPedia に登録されるまでレポートに出ません。登録はベンダーの発表から数日遅れることがあります。

## セットアップ

1. Claude サブスクリプションのトークンを発行し、Secret に登録します。
   ```bash
   claude setup-token                       # 表示されたトークンをコピー
   gh secret set CLAUDE_CODE_OAUTH_TOKEN    # 貼り付けて Enter
   ```
2. Settings → Pages → Source を「GitHub Actions」にします。
3. Actions タブで `Daily vulnerability digest` を手動実行し、動作を確かめます。

## 設定（`config.json`）

| 項目 | 説明 |
|---|---|
| `late_days` | 対象日より前の日付で、まだ載っていないもの（遅れて公開されたもの）を拾う日数（既定7日） |
| `max_entries_per_day` | 1日に要約する件数の上限（CVE ごとにまとめた後の件数。同じ製品の項目はまとめて1件と数える）。KEV 掲載・critical・EPSS がしきい値以上のものは上限に関係なく要約する |
| `max_summaries_per_day` | 1日に要約する CVE の総数の上限（同じ製品のまとめで要約が増えすぎないようにする） |
| `grouping.vendor_min_products` | 同じベンダーの製品がこの種類数以上出た日（月例パッチなど）は、ベンダー単位で1つにまとめる |
| `grouping.max_entries_per_group` | 1つのまとめから要約する件数の上限（KEV 掲載などの必ず要約するものは除く） |
| `alerts` | JPCERT/CC の注意喚起・IPA の重要なセキュリティ情報の RSS。タイトルに CVE があれば、その項目に 🇯🇵注意喚起 を付け、優先度を「高」以上にする |
| `news` | インシデント・ニュースの RSS（`feeds`。公式発表のフィードには `"official": true` を付ける）。`max_per_day` は1日に集める記事の上限、`excerpt_max_chars` は Claude に渡す抜粋の文字数。記事の本文は取得しない |
| `vulnrichment` | CISA Vulnrichment の SSVC（悪用確認・PoC 公開など）を CVE ごとに取得する。`watch_days` は、以前に載せた項目の評価を見張る日数。この期間に PoC 公開・悪用確認などが付いたら続報にする |
| `sources.jvn.min_cvss` | JVN の対象にする CVSS の下限 |
| `sources.jvn.always_include_jpcert` | JPCERT/CC 調整分（`JVNDB-xxxx-000xxx`）を CVSS によらず含めるか |
| `sources.ghsa.severities` | GitHub Advisory の対象にする深刻度 |
| `epss.levels` | EPSS の段階。スコアが `min` 以上なら、優先度を `priority` 以上にする（既定: 10% 以上で高、50% 以上で緊急） |
| `epss.watch_days` | 以前に載せた項目の EPSS を見張る日数。この期間に上の段階に上がったら続報にする |

条件を広げても、すでに対象外にした項目は自動では載りません（→ [運用ガイド](guide/operations.md#条件を変えたあとに拾い直す)）。

## ドキュメント

| ドキュメント | 内容 |
|---|---|
| [仕組み](guide/how-it-works.md) | 処理の流れ、CVE ごとのまとめと続報、要約の上限、日付の扱い、ページの構成 |
| [運用ガイド](guide/operations.md) | 問題の通知、ローカル実行、拾い直し、過去のまとめの作り直し |
| [データの形式](guide/data-format.md) | `data/YYYY-MM-DD.json` の中身 |

## 自分の環境への影響確認

環境の情報はリポジトリに置かず、各環境のローカルで [vuln-check-local](https://github.com/h-mochizuki/vuln-check-local) を使って照合します。

```bash
# 最新のリリースの版を調べ、その版のファイルをダウンロードし、チェックサムを確かめてから実行する
repo=https://github.com/h-mochizuki/vuln-check-local
tag=$(curl -sSfLI -o /dev/null -w '%{url_effective}' "$repo/releases/latest" | sed 's#.*/##')
curl -sSfL -O "$repo/releases/download/$tag/vuln_check.py" -O "$repo/releases/download/$tag/vuln_check.py.sha256"
sha256sum -c vuln_check.py.sha256 && python3 vuln_check.py ~/projects
```

Windows での実行方法や、版の固定・来歴（attestation）の確かめ方は、[vuln-check-local の README](https://github.com/h-mochizuki/vuln-check-local#使い方) を見てください。
