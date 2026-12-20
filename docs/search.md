---
layout: default
title: "脆弱性情報を検索"
---

# 脆弱性情報を検索

[← ホームに戻る](./) ／ [読み方と用語集](how-to-read.html)

これまでのまとめに載せた項目（要約なしの項目と、📰 インシデント・ニュースの話題を含む）から探せます。CVE 番号・製品名・パッケージ名・要約の語句で検索できます。スペースで区切ると、すべての語を含む項目だけを表示します。

<form id="search-form" onsubmit="return false">
  <p>
    <input type="search" id="q" placeholder="例: CVE-2026-1234 / Chrome / リモートコード実行" style="width:100%;max-width:36em;padding:4px 6px" autocomplete="off">
  </p>
  <p>
    <strong>優先度</strong>:
    <label><input type="checkbox" name="prio" value="緊急" checked> 🔴 緊急</label>
    <label><input type="checkbox" name="prio" value="高" checked> 🟠 高</label>
    <label><input type="checkbox" name="prio" value="中" checked> 🟡 中</label>
    <label><input type="checkbox" name="prio" value="低" checked> ⚪ 低</label>
    <label><input type="checkbox" name="prio" value="" checked> 要約なし</label>
    ／ <label><input type="checkbox" id="kev"> 🚨 KEV 掲載（悪用確認済み）のみ</label>
  </p>
  <p>
    <strong>期間</strong>:
    <input type="date" id="from"> 〜 <input type="date" id="to">
    <button type="button" data-days="7">直近7日</button>
    <button type="button" data-days="30">直近30日</button>
    <button type="button" data-days="0">全期間</button>
  </p>
</form>

<p id="search-status">検索データを読み込んでいます…</p>

<table id="search-results" hidden>
  <thead><tr><th>日付</th><th>優先度</th><th>CVE / ID</th><th>概要</th><th>情報源</th></tr></thead>
  <tbody></tbody>
</table>

<p id="search-more" hidden><button type="button">さらに表示</button></p>

<noscript>検索には JavaScript を有効にしてください。</noscript>

<script src="assets/js/search.js"></script>
