# vuln-digest-ja の開発ルール

このファイルは、リポジトリを変更するときのルールです。脆弱性の要約（毎朝の自動実行、`scripts/rebuild.py`）では、`prompts/summarize.md` の指示だけに従います。

## 変更の進め方

- 変更はブランチを切って PR にする。`main` へ直接 push しない。マージはユーザーが行う。
- `main` には GitHub Actions が毎日データを push する。作業の前に `main` を最新にする。
- コミットメッセージと PR は日本語で書く。
- vuln-check-local の変更も必要で、マージの順番に決まりがある場合は、PR の本文に書く。

## テスト

```bash
python3 -m unittest discover -s tests
```

通信も Claude も使わない。

## データの扱い

- `data/` と、`docs/` のレポート・一覧・検索用の索引は、スクリプトが作る。手で直さず、作るスクリプトを直す。
- 表示だけの変更は `python3 scripts/render.py --rerender`、優先度の基準の変更は `python3 scripts/rerate.py` で過去の日に反映する。どちらも要約し直さない。
- `scripts/rebuild.py` は、取得元に残っていないデータを失う。使う前に `.claude/skills/rebuild-digest/SKILL.md` を読み、複製で試して、消えるものがないか確かめる。
- 要約の作り直し、速報（`mode: today`）、ワークフローの手動実行は、Claude の利用枠を使う。実行する前にユーザーへ確認する。
- 優先度の判定（`entries.rate`）を変えるときは、`entries.PRIORITY_RULE` の番号を上げる。
- `data/*.json` の形式は vuln-check-local も読む。変えるときは、vuln-check-local への影響を確かめる。

## GitHub Actions

- 使う Action は commit SHA で固定し、`# vX.Y.Z` を添える。
- 外部から集めた文章を読む要約のジョブには、書き込み権限を持たせない。

## 参照先

| 知りたいこと | 文書 |
|---|---|
| 概要と設定項目 | [README.md](README.md) |
| 処理の流れ、優先度、続報の決め方 | [guide/how-it-works.md](guide/how-it-works.md) |
| 手動実行、障害対応、過去分の扱い | [guide/operations.md](guide/operations.md) |
| データの形式 | [guide/data-format.md](guide/data-format.md) |
