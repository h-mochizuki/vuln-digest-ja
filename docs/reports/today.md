---
layout: default
title: "脆弱性情報 速報 2026-12-16（暫定）"
---

# 脆弱性情報 速報 2026-12-16（暫定）

[← ホームに戻る](../) ／ [2026年12月の一覧](../archive/2026-12.html) ／ [読み方と用語集](../how-to-read.html) ／ [🔍 検索](../search.html)

> ⏳ **暫定版です。** 2026-12-16 の 0:00 から 12:23 までの分です。翌朝 7:00 ごろの実行で確定版に置き換わります。構成や要約は確定版で変わることがあります。

| 区分 | 件数 |
|---|---|
| [新規](#list)（CVE ごとにまとめた件数） | 5 |
| 続報（以前に載せた CVE の新しい情報） | 0 |

| 情報源 | 新規 | 続報 |
|---|---|---|
| CISA KEV | 0 | 0 |
| JVN iPedia | 0 | 0 |
| GitHub Advisory | 5 | 0 |

※ 1つの CVE が複数の情報源に載っている場合は、それぞれの情報源で数えています。

## 今日のポイント

本日は GitHub Advisory 由来の OSS 脆弱性5件で、いずれも優先度は「高」です。KEV 掲載や国内向け注意喚起はありません。Elixir/Erlang の HTTP 系ライブラリ hpax（CVE-2026-58226）と Mint（CVE-2026-56810）には、認証なしでリモートから攻撃できるサービス拒否の脆弱性があり、PoC が公開され攻撃の自動化も可能と評価されています（EPSS は低めですが、公開直後のため危険度を低く見るべきではありません）。network-ai は署名検証が実質無効で権限昇格が可能（CVSS 8.6）、Coder の VS Code 拡張は悪意あるリポジトリを開くだけでコマンドが実行されるおそれがあります。

<h2 id="list">一覧</h2>

🌐 は、認証なし・ユーザー操作なしでネットワークから攻撃できるものです（CVSS による）。同じ製品の項目は1行にまとめています。

| 優先度 | CVE / ID | 概要 | 情報源 |
|---|---|---|---|
| <span data-sort="1">🟠 高</span> | [CVE-2026-58226](#cve-2026-58226) | 🌐 hpax: HPACK整数デコードの無制限処理によるCPU DoS | GHSA ・ 💥PoC |
| <span data-sort="1">🟠 高</span> | [CVE-2026-56810](#cve-2026-56810) | 🌐 Mint: HTTP/1チャンク応答デコーダのメモリ枯渇DoS | GHSA ・ 💥PoC |
| <span data-sort="1">🟠 高</span> | [GHSA-3jf7-33vc-hgf4](#ghsa-3jf7-33vc-hgf4) | 🌐 network-ai: APSAdapterの署名検証欠如による権限昇格 | GHSA |
| <span data-sort="1">🟠 高</span> | [CVE-2026-69154](#cve-2026-69154) | Coder VS Code拡張: ワークスペース設定経由のコマンド実行 | GHSA |
| <span data-sort="1">🟠 高</span> | [GHSA-vp5h-xh25-44wf](#ghsa-vp5h-xh25-44wf) | 🌐 MPP EVM: 支払い証明を別のチャレンジで再利用可能 | GHSA |

## 詳細

<h3 id="cve-2026-58226">🟠 高 hpax: HPACK整数デコードの無制限処理によるCPU DoS</h3>

- **CVE**: CVE-2026-58226
- **情報源**: [GHSA-jj2p-32j7-whj2](https://github.com/advisories/GHSA-jj2p-32j7-whj2)（GHSA）
- **概要**: Elixir 製 HTTP/2 ヘッダ圧縮（HPACK）デコーダ hpax は、可変長整数のデコード時に値や継続オクテット数の上限を設けていません。認証不要のリモート攻撃者が、長く連なる継続オクテットを含む小さなヘッダブロックを送るだけで、サーバに大きな CPU 負荷をかけてサービス拒否を引き起こせます。CISA SSVC では PoC が公開済みで、攻撃の自動化が可能と評価されています。
- **影響範囲**: Erlang/Elixir パッケージ hpax 0.1.1 以上 1.0.4 未満（Mint/Bandit などで利用）
- **対応**: hpax を 1.0.4 以降へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N`）
- **弱点の種類**: [CWE-407](https://cwe.mitre.org/data/definitions/407.html)
- **悪用の状況（CISA の評価）**: 💥 PoC（実証コード）が公開 ／ 攻撃を自動化できる ／ 影響は一部にとどまる（CVE-2026-58226、2026-07-06 時点）
- **EPSS**: CVE-2026-58226 は 0.6%（上位 51%）（2026-12-15 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: erlang:hpax &gt;= 0.1.1, &lt; 1.0.4（修正: 1.0.4）

<h3 id="cve-2026-56810">🟠 高 Mint: HTTP/1チャンク応答デコーダのメモリ枯渇DoS</h3>

- **CVE**: CVE-2026-56810
- **情報源**: [GHSA-c59h-fq4p-r36r](https://github.com/advisories/GHSA-c59h-fq4p-r36r)（GHSA）
- **概要**: Elixir 製 HTTP クライアント Mint は、チャンク転送エンコーディングの応答をデコードする際、チャンクサイズに上限を設けずに受信済みデータをすべてメモリに保持します。悪意のある、または侵害されたサーバが巨大なチャンクを宣言して少しずつ送ることで、クライアントのメモリを枯渇させられます。リダイレクトや SSRF 経由で攻撃者のサーバに接続させられる場合にも悪用されえます。CISA SSVC では PoC が公開済みで、攻撃の自動化が可能と評価されています。
- **影響範囲**: Erlang/Elixir パッケージ mint 0.5.0 以上 1.9.1 未満
- **対応**: mint を 1.9.1 以降へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N`）
- **弱点の種類**: [CWE-770](https://cwe.mitre.org/data/definitions/770.html)
- **悪用の状況（CISA の評価）**: 💥 PoC（実証コード）が公開 ／ 攻撃を自動化できる ／ 影響は一部にとどまる（CVE-2026-56810、2026-07-06 時点）
- **EPSS**: CVE-2026-56810 は 0.4%（上位 61%）（2026-12-15 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: erlang:mint &gt;= 0.5.0, &lt; 1.9.1（修正: 1.9.1）

<h3 id="ghsa-3jf7-33vc-hgf4">🟠 高 network-ai: APSAdapterの署名検証欠如による権限昇格</h3>

- **CVE**: なし
- **情報源**: [GHSA-3jf7-33vc-hgf4](https://github.com/advisories/GHSA-3jf7-33vc-hgf4)（GHSA CVSS 8.6）
- **概要**: network-ai の APSAdapter は既定でローカル検証モードで動作し、独自の検証コールバックがない場合、空でない文字列であれば何でも有効な署名として扱います。認証なしのネットワーク攻撃者が、任意のスコープ（例: shell:exec）と1文字の偽署名を含むペイロードを送るだけで、AuthGuardian から署名済みの権限付与トークンを取得できます。
- **影響範囲**: npm パッケージ network-ai 5.13.3 以下
- **対応**: network-ai を 5.13.4 以降へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L`）
- **弱点の種類**: [CWE-347](https://cwe.mitre.org/data/definitions/347.html)
- **パッケージ**: npm:network-ai &lt;= 5.13.3（修正: 5.13.4）

<h3 id="cve-2026-69154">🟠 高 Coder VS Code拡張: ワークスペース設定経由のコマンド実行</h3>

- **CVE**: CVE-2026-69154
- **情報源**: [GHSA-9q2g-22gh-hmgg](https://github.com/advisories/GHSA-9q2g-22gh-hmgg)（GHSA CVSS 7.8）
- **概要**: Coder の VS Code 拡張は、ワークスペースやフォルダの設定で、セキュリティ上重要な設定を上書きできました。悪意あるリポジトリの .vscode/settings.json で coder.headerCommand などを書き換えると、拡張が有効化された際にそのコマンドがシェルで実行されます。そのほか CLI の差し替え、TLS 検証の無効化、認証情報の扱いの変更も可能でした。被害者が当該リポジトリを開く必要があります。
- **影響範囲**: Coder VS Code 拡張（coder.coder-remote）0.1.20 以上 1.14.6 未満
- **対応**: 拡張を 1.14.6 以降へアップデートしてください。出所不明のリポジトリをワークスペースとして開かないよう注意してください。
- **攻撃条件**: ローカル・認証不要・ユーザー操作が必要（`CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H`）
- **弱点の種類**: [CWE-15](https://cwe.mitre.org/data/definitions/15.html)
- **悪用の状況（CISA の評価）**: 悪用・PoC は確認されていない ／ 攻撃の自動化は難しい ／ システム全体を制御される（CVE-2026-69154、2026-11-18 時点）
- **EPSS**: CVE-2026-69154 は 0.2%（上位 91%）（2026-12-15 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: npm:coder.coder-remote &gt;= 0.1.20, &lt; 1.14.6（修正: 1.14.6）

<h3 id="ghsa-vp5h-xh25-44wf">🟠 高 MPP EVM: 支払い証明を別のチャレンジで再利用可能</h3>

- **CVE**: なし
- **情報源**: [GHSA-vp5h-xh25-44wf](https://github.com/advisories/GHSA-vp5h-xh25-44wf)（GHSA）
- **概要**: MPP.Methods.EVM.verify/2 は、ブロードキャスト済みトランザクションを token・宛先・金額だけで照合し、チャレンジや過去の使用との単回利用の紐付けを行っていませんでした。固定価格のルートでは、過去の一度の送金で条件に合うものを使い回して、以降の課金を何度でも通過できる（支払い証明のリプレイ）おそれがあります。
- **影響範囲**: Erlang/Elixir パッケージ mpp 0.3.0 以上 0.6.3 未満（0.6.2 まで）
- **対応**: mpp を 0.6.3 以降へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N`）
- **弱点の種類**: [CWE-294](https://cwe.mitre.org/data/definitions/294.html)
- **パッケージ**: erlang:mpp &gt;= 0.3.0, &lt; 0.6.3（修正: 0.6.3）

<script src="../assets/js/table-sort.js"></script>
