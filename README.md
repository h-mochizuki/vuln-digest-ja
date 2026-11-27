# vuln-digest-ja

脆弱性情報の新着を毎日自動で収集し、Claude で日本語に要約して GitHub Pages に公開します。

- **情報源**: CISA KEV（悪用確認済み）／JVN iPedia／GitHub Advisory Database
- **実行**: GitHub Actions で毎日 07:00 JST に実行（手動実行も可能）
- **要約**: Claude Code GitHub Action（Claude サブスクリプションで動作。API の従量課金なし）
- **出力**: GitHub Pages（`docs/`）と構造化データ（`data/YYYY-MM-DD.json`）

## 仕組み

```
collect.py ──▶ work/new_items.json ──▶ Claude（日本語要約）──▶ work/summaries.json
     │                                                              │
     └── state/seen.json（既読管理）              render.py ◀────────┘
                                                     │
                                  docs/reports/*.md, data/*.json ──▶ commit ──▶ GitHub Pages
```

- 既読の ID は `state/seen.json` で管理し、新着だけを処理します。
- 要約に失敗した場合は原文のままレポートを出します（既読状態はレポートが出た時点で更新）。
- 初回実行時は直近 `initial_lookback_days` 日分だけを対象にします。

## 設定（`config.json`）

| 項目 | 説明 |
|---|---|
| `initial_lookback_days` | 初回実行時にさかのぼる日数 |
| `max_items_per_source` | 1回の実行で情報源ごとに扱う最大件数（超過分は件数のみ表示） |
| `sources.jvn.min_cvss` | JVN の対象にする CVSS スコアの下限（JVN は件数が多いため） |
| `sources.ghsa.severities` | GitHub Advisory の対象にする深刻度 |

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
claude -p "prompts/summarize.md を読み、その指示に従って work/new_items.json を要約し work/summaries.json に書き出してください。" --allowedTools "Read,Write"
python3 scripts/render.py
```

## 今後の拡張: 自分の環境への影響確認

`data/YYYY-MM-DD.json` には、製品名・CPE・パッケージ名・影響バージョンが構造化されて保存されています。今後は次のように拡張する予定です。

1. 自分が使っている製品・ライブラリの一覧（インベントリ）を用意する
   - 例: 利用中の OS／ミドルウェア／SaaS の一覧、各アプリの `package-lock.json` や `requirements.txt`、SBOM
   - このリポジトリは Public なので、**インベントリは別の Private リポジトリに置く**ことを推奨します
2. 新着データとインベントリを照合する（パッケージ名とバージョン範囲での機械的な照合と、Claude による製品名の曖昧な照合）
3. 影響がありそうなものを Private リポジトリの Issue として起票する
