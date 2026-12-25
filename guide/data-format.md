# データの形式（`data/YYYY-MM-DD.json`）

[vuln-check-local](https://github.com/h-mochizuki/vuln-check-local) などから使うための、日ごとのデータです（`version: 2`）。新着が0件の日も作ります。

| キー | 内容 |
|---|---|
| `entries` | 新規の項目（CVE ごと）。`key`・`cves`・`sources`（各情報源の元の情報。EPSS は `extra.epss`）・`summary`（日本語の要約と優先度。CVSS 9.0 以上で、警戒を促す文を要約に書かせたものは `warned: true`）・`previous`（一部が以前に載っている場合の参照）・`updates`（後日の続報。`kind`（`kev` / `ssvc` / `epss`）・`date`・`cve`・`priority_from`・`priority_to` と、EPSS なら `score` など、SSVC なら `ssvc`） |
| `followups` | 続報。`item`（新しく出た情報源の情報。EPSS の続報は `source: "epss"` で、`extra` に新しい EPSS と優先度の変化。SSVC の続報は `source: "ssvc"` で、`extra` に新しい `ssvc` と優先度の変化）と `original`（最初に載せた日と項目） |
| `overflow_entries` | 上限を超えた項目（要約なし） |
| `groups` | 同じ製品の項目のまとめ。キーはグループの id（`group-<最初の CVE>`）で、`product_key`・`kind`（`product` か、ベンダー単位の `vendor`）・`product`（表示用の製品名）・`summary`（`title_ja`・`summary_ja`・`action_ja`）を持つ。属する項目には `entries[].group` にこの id が入る |
| `news` | インシデント・ニュースの記事。`id`（URL）・`source`・`source_name`（出典）・`official`（公式発表なら true、報道なら false）・`title`・`url`・`published`・`date`。RSS の抜粋は保存しない。このキーを足す前の日にはない |
| `news_topics` | Claude が選び、同じ出来事をまとめたニュースの話題。`key`（最初の記事の key。`news-` と URL の SHA-1 の先頭10文字）・`title_ja`・`summary_ja`・`impact_ja`・`priority`・`items`（含まれる記事の key）。要約がなければ `null` かキーなし |
| `alerts` | 国内の注意喚起。`source`（`jpcert` / `ipa`）・`title`・`url`・`date`・`updated`・`cves`（タイトルにある CVE）・`related`（関連する項目へのリンク先 `{cve, date, key}`） |

情報源の `extra` には、`cvss_vector`（JVN・GHSA の CVSS ベクタ）、KEV の `references`（`notes` 欄のベンダー情報の URL。`extra.kev.references` も同じ）、`vendors`（JVN・KEV のベンダー名）、`alerts`（関連する国内の注意喚起）、`ssvc`（CISA の評価。`exploitation`・`automatable`・`technical_impact`・`date`）が入ります。
| `items` / `overflow_items` | 上の3つを、情報源ごとの1件ずつに展開したもの（各件に要約と優先度付き）。照合にはこちらが簡単。各件の `priority` は、まとめが決めた最終的な優先度（`summary.priority` と同じ基準。要約なしの項目にも付ける。後日の続報で上がった分も反映し、EPSS で上がったときは `epss_raised: true`）。vuln-check-local はこれをそのまま使う |
| `overview` | 今日のポイント |
| `priority_rule` | 優先度の基準の版。`2` は悪用の状況を中心にした今の基準。キーがない日は、CVSS を中心にした以前の基準 |
| `errors` | 取得に失敗した情報源 |
| `jvn_gap` | その日の JVN の項目が欠けている可能性があれば `true`（なければキーなし）。後の日の実行で補っても残る |
| `jvn_year_feeds` | 欠けた分を補うために読んだ年ごとの RSS（年 → `Last-Modified`）。同じ内容を取り直さないための記録 |
| `epss` | その日に使った EPSS のモデル（`model_version`）とスコアの日付（`score_date`）。モデルが変わった日は `rebaseline`（続報を出さずに基準にした段階） |
