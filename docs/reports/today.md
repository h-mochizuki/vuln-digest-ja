---
layout: default
title: "脆弱性情報 速報 2026-12-12（暫定）"
---

# 脆弱性情報 速報 2026-12-12（暫定）

[← ホームに戻る](../) ／ [2026年12月の一覧](../archive/2026-12.html) ／ [読み方と用語集](../how-to-read.html) ／ [🔍 検索](../search.html)

> ⏳ **暫定版です。** 2026-12-12 の 0:00 から 07:34 までの分です。翌朝 7:00 ごろの実行で確定版に置き換わります。構成や要約は確定版で変わることがあります。

| 区分 | 件数 |
|---|---|
| [新規](#list)（CVE ごとにまとめた件数） | 11 |
| 続報（以前に載せた CVE の新しい情報） | 0 |

| 情報源 | 新規 | 続報 |
|---|---|---|
| CISA KEV | 0 | 0 |
| JVN iPedia | 0 | 0 |
| GitHub Advisory | 11 | 0 |

※ 1つの CVE が複数の情報源に載っている場合は、それぞれの情報源で数えています。

## 今日のポイント

この日は OSS パッケージの脆弱性 11 件が追加され、CISA KEV 掲載（悪用確認済み）のものはありません。注目は fastCRW（crw-server）の SSRF で、認証なしでリモートから攻撃でき、PoC が公開されており攻撃の自動化も可能とされています。CircleCI MCP Server では、認証なしの CI 内コード実行につながる問題（ネットワーク隣接からの攻撃）とパストラバーサルの 2 件が同時に公開されました。FrontMCP の JWT 検証バイパスや middleware-if-unless の認証回避など、認証・認可を迂回する脆弱性も複数あります。EPSS はいずれも低い（0.1 未満）ですが、公開直後のため危険度が低いとは言えません。

<h2 id="list">一覧</h2>

🌐 は、認証なし・ユーザー操作なしでネットワークから攻撃できるものです（CVSS による）。同じ製品の項目は1行にまとめています。

| 優先度 | CVE / ID | 概要 | 情報源 |
|---|---|---|---|
| <span data-sort="1">🟠 高</span> | [CVE-2026-87007](#cve-2026-87007) | 🌐 fastCRW (crw-server) の JS レンダリング経由 SSRF | GHSA ・ 💥PoC |
| <span data-sort="1">🟠 高</span> | [CVE-2026-95858](#cve-2026-95858)<br>[CVE-2026-95857](#cve-2026-95857) | [CircleCI MCP Server の認証・パス検証の不備（2件）](#group-cve-2026-95858) | GHSA |
| <span data-sort="1">🟠 高</span> | [CVE-2026-67532](#cve-2026-67532) | FrontMCP の JWT 発行者・audience 検証バイパス | GHSA |
| <span data-sort="1">🟠 高</span> | [CVE-2026-149199](#cve-2026-149199) | CliInvoke の引数インジェクション | GHSA |
| <span data-sort="1">🟠 高</span> | [CVE-2026-85998](#cve-2026-85998)<br>[CVE-2026-85997](#cve-2026-85997) | 🌐 [sdns の DNS キャッシュ・委任処理の不備（2件）](#group-cve-2026-85998) | GHSA |
| <span data-sort="1">🟠 高</span> | [CVE-2026-85710](#cve-2026-85710) | 🌐 middleware-if-unless のキャッシュ衝突による認証回避 | GHSA |
| <span data-sort="1">🟠 高</span> | [CVE-2026-77566](#cve-2026-77566) | DevGuard の他組織 Webhook の改ざん・削除 | GHSA |
| <span data-sort="1">🟠 高</span> | [CVE-2026-85280](#cve-2026-85280) | 🌐 go-openapi swag の YAML エイリアス展開による DoS | GHSA |
| <span data-sort="1">🟠 高</span> | [GHSA-g5c8-w9fp-h5vm](#ghsa-g5c8-w9fp-h5vm) | 🌐 convex-helpers のカーソルによる範囲制限の回避 | GHSA |

## 詳細

<h3 id="cve-2026-87007">🟠 高 fastCRW (crw-server) の JS レンダリング経由 SSRF</h3>

- **CVE**: CVE-2026-87007
- **情報源**: [GHSA-5jp3-339h-vxqw](https://github.com/advisories/GHSA-5jp3-339h-vxqw)（GHSA CVSS 7.5）
- **概要**: crw-server の SSRF 対策は最初に指定された URL にしか適用されず、JS レンダリング（CDP）層ではリダイレクト先が検証されません。外部のオープンリダイレクトを経由して、攻撃者が内部ネットワーク（RFC1918・ループバック・リンクローカル）へアクセスし、応答内容を取得できます。標準設定では認証なしで悪用でき（AV:N/PR:N/UI:N）、CISA SSVC では PoC あり・自動化可能と評価されています。
- **影響範囲**: Rust crate crw-renderer、crw-server 0.29.0 以前
- **対応**: 0.30.0 へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`）
- **弱点の種類**: [CWE-441](https://cwe.mitre.org/data/definitions/441.html)、[CWE-918](https://cwe.mitre.org/data/definitions/918.html)
- **悪用の状況（CISA の評価）**: 💥 PoC（実証コード）が公開 ／ 攻撃を自動化できる ／ 影響は一部にとどまる（CVE-2026-87007、2026-12-10 時点）
- **EPSS**: CVE-2026-87007 は 1.3%（上位 28%）（2026-12-11 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: rust:crw-renderer &lt;= 0.29.0（修正: 0.30.0） ／ rust:crw-server &lt;= 0.29.0（修正: 0.30.0）

<h3 id="group-cve-2026-95858">🟠 高 CircleCI MCP Server の認証・パス検証の不備（2件）</h3>

- **製品**: npm:@circleci/mcp-server-circleci
- **全体の概要**: リモート転送で認証なしのアクセスを許す問題（CVE-2026-95858）と、出力先パスの検証がなく任意のファイルを書き込めるパストラバーサル（CVE-2026-95857）が含まれます。特に前者は、CI 上でのコード実行やシークレット窃取につながるおそれがあります。
- **全体の対応**: @circleci/mcp-server-circleci を 0.19.2 へアップデートすれば、両方の修正が含まれます。
- **含まれる項目**: 🟠 高 [CVE-2026-95858](#cve-2026-95858) ／ 🟠 高 [CVE-2026-95857](#cve-2026-95857)

<h4 id="cve-2026-95858">🟠 高 CircleCI MCP Server のリモート認証なしアクセス</h4>

- **CVE**: CVE-2026-95858
- **情報源**: [GHSA-xv5j-cwgj-22r4](https://github.com/advisories/GHSA-xv5j-cwgj-22r4)（GHSA）
- **概要**: 共有トークン方式（REQUIRE_REQUEST_TOKEN=false）で動かす場合、Host/Origin の検査は非ブラウザのクライアントが偽装できるため、ネットワーク隣接の攻撃者が認証なしで /mcp に到達できます。run_pipeline などのツールをサーバーの組織用トークンで実行され、CI 上でのコード実行や、シークレット・OIDC 識別情報へのアクセスにつながります。
- **影響範囲**: @circleci/mcp-server-circleci 0.16.1 以上 0.19.1 以下（npm）
- **対応**: 0.19.2 へアップデートしてください。共有トークン方式を使う場合は、信頼できるネットワークからのみ到達できるようにしてください。
- **攻撃条件**: 隣接ネットワークから・認証不要・ユーザー操作不要（`CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X`）
- **弱点の種類**: [CWE-287](https://cwe.mitre.org/data/definitions/287.html)、[CWE-1327](https://cwe.mitre.org/data/definitions/1327.html)
- **悪用の状況（CISA の評価）**: 悪用・PoC は確認されていない ／ 攻撃の自動化は難しい ／ システム全体を制御される（CVE-2026-95858、2026-12-10 時点）
- **EPSS**: CVE-2026-95858 は 0.3%（上位 71%）（2026-12-11 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: npm:@circleci/mcp-server-circleci &gt;= 0.16.1, &lt;= 0.19.1（修正: 0.19.2）

<h4 id="cve-2026-95857">🟠 高 CircleCI MCP Server のパストラバーサル</h4>

- **CVE**: CVE-2026-95857
- **情報源**: [GHSA-4pxc-9x5p-39fc](https://github.com/advisories/GHSA-4pxc-9x5p-39fc)（GHSA CVSS 8.8）
- **概要**: get_build_failure_logs と download_usage_api_data の outputDir などがパス検証なしでファイル操作に使われ、サーバープロセスが書き込める任意の場所にファイルを作成できます。find_underused_resource_classes では読み取り側にも同様の問題があります。LLM へのプロンプトインジェクションや HTTP トランスポート経由で悪用され得ます。
- **影響範囲**: @circleci/mcp-server-circleci 0.19.1 未満（npm）
- **対応**: 0.19.1 以降へアップデートしてください。回避策はなく、更新できない場合は該当ツールの利用を避けるかプロセスの権限を制限してください。
- **攻撃条件**: ネットワーク経由・低い権限が必要・ユーザー操作不要（`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`）
- **弱点の種類**: [CWE-22](https://cwe.mitre.org/data/definitions/22.html)
- **悪用の状況（CISA の評価）**: 悪用・PoC は確認されていない ／ 攻撃の自動化は難しい ／ システム全体を制御される（CVE-2026-95857、2026-12-10 時点）
- **EPSS**: CVE-2026-95857 は 0.8%（上位 43%）（2026-12-11 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: npm:@circleci/mcp-server-circleci &lt; 0.19.1（修正: 0.19.1）

<h3 id="cve-2026-67532">🟠 高 FrontMCP の JWT 発行者・audience 検証バイパス</h3>

- **CVE**: CVE-2026-67532
- **情報源**: [GHSA-hvvp-67p3-j379](https://github.com/advisories/GHSA-hvvp-67p3-j379)（GHSA CVSS 8.1）
- **概要**: transparent モードの verifyTransparentToken() が、未検証の JWT 内の iss を許可リストに追加するため、発行者の検査が常に通ります。さらに audience の検証もなく、設定された JWKS の鍵で署名されたトークンなら発行元を問わず認証を通過し、他サービス向けトークンの再利用も可能です。低権限の攻撃者がリモートから認証を回避できます。
- **影響範囲**: @frontmcp/auth および @frontmcp/sdk 1.5.4 未満（npm）
- **対応**: 1.5.4 へアップデートしてください。
- **攻撃条件**: ネットワーク経由・低い権限が必要・ユーザー操作不要（`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`）
- **弱点の種類**: [CWE-287](https://cwe.mitre.org/data/definitions/287.html)
- **EPSS**: CVE-2026-67532 は 0.4%（上位 62%）（2026-12-11 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: npm:@frontmcp/auth &lt; 1.5.4（修正: 1.5.4） ／ npm:@frontmcp/sdk &lt; 1.5.4（修正: 1.5.4）

<h3 id="cve-2026-149199">🟠 高 CliInvoke の引数インジェクション</h3>

- **CVE**: CVE-2026-149199
- **情報源**: [GHSA-h4rx-7jm8-fr3g](https://github.com/advisories/GHSA-h4rx-7jm8-fr3g)（GHSA CVSS 7.8）
- **概要**: シェルを使わない実行経路で、runner（sudo、doas、pkexec、runas など）の引数と対象パスの間に「--」が挿入されません。攻撃者が TargetFilePath を操作できる場合、先頭が「-」の値が runner のオプションとして解釈され、sudo の -i や -s などで権限昇格の挙動を変えられます。ローカルでの攻撃（AV:L）が前提です。
- **影響範囲**: NuGet の CliInvoke 2.8.5、2.9.4、2.10.5〜2.10.7、2.11.0〜2.11.4、3.0.0-beta.2〜3.0.2、3.1.0-alpha.1〜3.1.0-beta.1、および AlastairLundy.CliInvoke 2.0.2
- **対応**: 2.10.8、2.11.5、3.0.3、3.1.0-beta.2 のうち該当する系列の修正版へアップデートしてください。AlastairLundy.CliInvoke 2.0.2 には修正版がありません。
- **攻撃条件**: ローカル・低い権限が必要・ユーザー操作不要（`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`）
- **弱点の種類**: [CWE-88](https://cwe.mitre.org/data/definitions/88.html)
- **パッケージ**: nuget:CliInvoke = 2.8.5（修正: 2.10.8） ／ nuget:CliInvoke = 2.9.4（修正: 2.10.8） ／ nuget:CliInvoke &gt;= 2.10.5, &lt;= 2.10.7（修正: 2.10.8） ／ nuget:CliInvoke &gt;= 2.11.0, &lt;= 2.11.4（修正: 2.11.5） ／ nuget:CliInvoke &gt;= 3.0.0-beta.2, &lt;= 3.0.2（修正: 3.0.3） ／ nuget:CliInvoke &gt;= 3.1.0-alpha.1, &lt;= 3.1.0-beta.1（修正: 3.1.0-beta.2） ／ nuget:AlastairLundy.CliInvoke = 2.0.2（修正版なし）

<h3 id="group-cve-2026-85998">🟠 高 sdns の DNS キャッシュ・委任処理の不備（2件）</h3>

- **製品**: go:github.com/semihalev/sdns
- **全体の概要**: CD ビット付きクエリで検証に失敗した回答がキャッシュされ他のクライアントに返される問題（CVE-2026-85998）と、プリフェッチで取り消された委任のドメインが残り続ける問題（CVE-2026-85997）が含まれます。共有リゾルバーでは前者の影響が大きくなります。
- **全体の対応**: github.com/semihalev/sdns を 1.7.3 へアップデートしてください。
- **含まれる項目**: 🟠 高 [CVE-2026-85998](#cve-2026-85998) ／ 🟠 高 [CVE-2026-85997](#cve-2026-85997)

<h4 id="cve-2026-85998">🟠 高 sdns の CD ビットによる DNS キャッシュ汚染</h4>

- **CVE**: CVE-2026-85998
- **情報源**: [GHSA-g5mh-6738-qgh9](https://github.com/advisories/GHSA-g5mh-6738-qgh9)（GHSA CVSS 7.5）
- **概要**: DNSSEC 検証が有効な sdns が、CD（検証無効）ビット付きのクエリで検証に失敗した回答をキャッシュし、その後の通常のクエリ（CD=0）に NOERROR として返します。本来は SERVFAIL とすべき回答が返るため、共有リゾルバー上で他のクライアントの DNSSEC 検証を無効化できます。認証なしでリモートから攻撃できます。
- **影響範囲**: github.com/semihalev/sdns 1.7.3 未満（1.7.2 で確認）
- **対応**: 1.7.3 へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N`）
- **弱点の種類**: [CWE-345](https://cwe.mitre.org/data/definitions/345.html)
- **EPSS**: CVE-2026-85998 は 0.3%（上位 73%）（2026-12-11 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: go:github.com/semihalev/sdns &lt; 1.7.3（修正: 1.7.3）

<h4 id="cve-2026-85997">🟠 高 sdns のプリフェッチによるゴーストドメイン問題</h4>

- **CVE**: CVE-2026-85997
- **情報源**: [GHSA-mqfw-f48p-2vc8](https://github.com/advisories/GHSA-mqfw-f48p-2vc8)（GHSA）
- **概要**: プリフェッチが有効な場合、親ゾーンが委任を取り消した後も、キャッシュ済みの NS 情報を使って旧子ゾーンのサーバーへ更新クエリを送り続けます。そのため削除済みのドメイン配下に対して肯定的な回答を返し続けます。検証はプリフェッチ有効・DNSSEC 無効などの特定条件のラボ環境で行われたものです。
- **影響範囲**: github.com/semihalev/sdns 1.7.3 未満（1.7.2 で確認）
- **対応**: 1.7.3 へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N`）
- **弱点の種類**: [CWE-672](https://cwe.mitre.org/data/definitions/672.html)
- **EPSS**: CVE-2026-85997 は 0.8%（上位 43%）（2026-12-11 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: go:github.com/semihalev/sdns &lt; 1.7.3（修正: 1.7.3）

<h3 id="cve-2026-85710">🟠 高 middleware-if-unless のキャッシュ衝突による認証回避</h3>

- **CVE**: CVE-2026-85710
- **情報源**: [GHSA-qh3v-q696-68m4](https://github.com/advisories/GHSA-qh3v-q696-68m4)（GHSA CVSS 7.4）
- **概要**: ルーターのキャッシュキーが配列の長さ・先頭・末尾の要素だけで作られるため、中間要素だけが異なる配列でキーが衝突します。同じファクトリで unless() を複数回呼ぶと、2 回目に古いルーターが再利用され、保護すべきルートで認証ミドルウェアが飛ばされる場合があります。成立には攻撃の複雑さが高い（AC:H）条件が必要です。
- **影響範囲**: middleware-if-unless 1.6.0（npm）
- **対応**: 1.6.1 へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`）
- **弱点の種類**: [CWE-288](https://cwe.mitre.org/data/definitions/288.html)
- **悪用の状況（CISA の評価）**: 悪用・PoC は確認されていない ／ 攻撃の自動化は難しい ／ システム全体を制御される（CVE-2026-85710、2026-12-11 時点）
- **EPSS**: CVE-2026-85710 は 0.7%（上位 45%）（2026-12-11 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: npm:middleware-if-unless = 1.6.0（修正: 1.6.1）

<h3 id="cve-2026-77566">🟠 高 DevGuard の他組織 Webhook の改ざん・削除</h3>

- **CVE**: CVE-2026-77566
- **情報源**: [GHSA-gxhm-8569-26mq](https://github.com/advisories/GHSA-gxhm-8569-26mq)（GHSA）
- **概要**: Webhook の更新・削除処理が、対象 Webhook が URL パスの組織に属するかを確認しません。自組織の管理者権限を持つ認証済みユーザーが、UUID を知っていれば他組織の Webhook の URL やシークレットを書き換えたり削除したりできます。
- **影響範囲**: github.com/l3montree-dev/devguard 1.9.1 未満
- **対応**: 1.9.1 へアップデートしてください。
- **攻撃条件**: ネットワーク経由・低い権限が必要・ユーザー操作不要（`CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`）
- **弱点の種類**: [CWE-285](https://cwe.mitre.org/data/definitions/285.html)、[CWE-862](https://cwe.mitre.org/data/definitions/862.html)
- **悪用の状況（CISA の評価）**: 悪用・PoC は確認されていない ／ 攻撃の自動化は難しい ／ システム全体を制御される（CVE-2026-77566、2026-12-10 時点）
- **EPSS**: CVE-2026-77566 は 0.6%（上位 48%）（2026-12-11 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: go:github.com/l3montree-dev/devguard &lt; 1.9.1（修正: 1.9.1）

<h3 id="cve-2026-85280">🟠 高 go-openapi swag の YAML エイリアス展開による DoS</h3>

- **CVE**: CVE-2026-85280
- **情報源**: [GHSA-hwp8-w8pv-xq8f](https://github.com/advisories/GHSA-hwp8-w8pv-xq8f)（GHSA）
- **概要**: yamlutils.YAMLToJSON が YAML のエイリアス参照を毎回再展開するため、いわゆる「billion laughs」型の文書で資源を使い果たします。認証なしのリモート攻撃者が 1 回のリクエストでプロセスを回復不能なエラーで停止させ、処理中の他のリクエストも巻き込めます。YAML を処理する go-openapi/go-swagger 利用側も影響を受けます。
- **影響範囲**: github.com/go-openapi/swag/yamlutils 0.27.0 以前
- **対応**: 0.27.1 へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N`）
- **弱点の種類**: [CWE-400](https://cwe.mitre.org/data/definitions/400.html)、[CWE-776](https://cwe.mitre.org/data/definitions/776.html)
- **悪用の状況（CISA の評価）**: 悪用・PoC は確認されていない ／ 攻撃の自動化は難しい ／ 影響は一部にとどまる（CVE-2026-85280、2026-12-11 時点）
- **EPSS**: CVE-2026-85280 は 0.6%（上位 52%）（2026-12-11 時点。今後30日以内に悪用される確率の推定値）
- **パッケージ**: go:github.com/go-openapi/swag/yamlutils &lt;= 0.27.0（修正: 0.27.1）

<h3 id="ghsa-g5c8-w9fp-h5vm">🟠 高 convex-helpers のカーソルによる範囲制限の回避</h3>

- **CVE**: なし
- **情報源**: [GHSA-g5c8-w9fp-h5vm](https://github.com/advisories/GHSA-g5c8-w9fp-h5vm)（GHSA）
- **概要**: stream と paginator の paginate() が、受け取った cursor／endCursor をクエリで宣言したインデックス範囲に照らして検証しません。クライアントが別のクエリ用のカーソルや手作りのカーソルを送ると、userId などの範囲制限を越えたデータを取得される場合があります。Convex のクラウド環境には一時的な修正が適用済みと記載されています。
- **影響範囲**: convex-helpers 0.1.64 以上 0.1.127 未満（npm）
- **対応**: 0.1.127 以降へアップデートしてください。
- **攻撃条件**: 🌐 ネットワーク経由・認証不要・ユーザー操作不要（`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N`）
- **弱点の種類**: [CWE-20](https://cwe.mitre.org/data/definitions/20.html)、[CWE-639](https://cwe.mitre.org/data/definitions/639.html)
- **パッケージ**: npm:convex-helpers &gt;= 0.1.64, &lt; 0.1.127（修正: 0.1.127）

<script src="../assets/js/table-sort.js"></script>
