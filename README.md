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

## ページの構成

| ページ | 内容 |
|---|---|
| ホーム（`docs/index.md`） | 直近30日の一覧と、月別アーカイブへのリンク |
| 月別アーカイブ（`docs/archive/YYYY-MM.md`） | その月の日ごとの一覧 |
| 日次レポート（`docs/reports/YYYY-MM-DD.md`） | その日に見つかった脆弱性の日本語要約 |

- レポートの日付は、脆弱性が公開された日ではなく、**このシステムが見つけた日**（実行した日）です。
- 同じ日に何度実行しても、その日のレポートは1つです。新しく見つかった分が追加され、すでに載っている項目は変わりません。

### 新着が0件の日

- 日次レポートは作りません。ホームと月別アーカイブには、**リンクなしで件数0の行**を出します。
- 取得に失敗した情報源があった日は、件数の欄に「⚠️ 一部の情報源を取得できず」と表示します。
- 0件の日にあとから新着が見つかった場合（手動実行など）は、その時点で日次レポートを作り、一覧の日付もリンクに変わります。
- `data/YYYY-MM-DD.json` は0件の日も作ります。一覧の行を出すためと、同じ日の2回目以降の実行で使うためです。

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

## 自分の環境への影響確認

環境の情報はリポジトリに置かず、各環境のローカルで照合します。照合には [vuln-check-local](https://github.com/h-mochizuki/vuln-check-local) を使います。

```bash
curl -sSL https://raw.githubusercontent.com/h-mochizuki/vuln-check-local/main/vuln_check.py | python3 - ~/projects
```
