// 検索ページ（search.md）: assets/search-index.json（render.py が作る）をブラウザ内で検索する。
// キーワードはスペース区切りの AND 検索で、大文字・小文字、全角・半角の違いは無視する。
// 条件は URL（?q=...&from=...）にも反映するので、検索結果をリンクで共有できる。
(function () {
  "use strict";

  var PAGE = 100; // 一度に表示する件数
  var BADGE = { "緊急": "🔴 緊急", "高": "🟠 高", "中": "🟡 中", "低": "⚪ 低", "": "要約なし" };
  var ORDER = { "緊急": 0, "高": 1, "中": 2, "低": 3, "": 4 };
  var SRC = { kev: "KEV", jvn: "JVN", ghsa: "GHSA", news: "📰ニュース" };

  var form = document.getElementById("search-form");
  var q = document.getElementById("q");
  var from = document.getElementById("from");
  var to = document.getElementById("to");
  var kev = document.getElementById("kev");
  var prios = form.querySelectorAll("input[name=prio]");
  var status = document.getElementById("search-status");
  var table = document.getElementById("search-results");
  var tbody = table.querySelector("tbody");
  var more = document.getElementById("search-more");

  var records = [];
  var hits = [];
  var shown = 0;

  function norm(s) {
    s = String(s || "");
    if (s.normalize) s = s.normalize("NFKC");
    return s.toLowerCase();
  }

  function esc(s) {
    return String(s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }

  function isoDaysAgo(latest, days) {
    var d = new Date(latest + "T00:00:00Z");
    d.setUTCDate(d.getUTCDate() - (days - 1));
    return d.toISOString().slice(0, 10);
  }

  function selectedPrios() {
    var set = {};
    for (var i = 0; i < prios.length; i++) if (prios[i].checked) set[prios[i].value] = true;
    return set;
  }

  function run() {
    var words = norm(q.value).split(/\s+/).filter(Boolean);
    var ps = selectedPrios();
    var f = from.value, t = to.value, kevOnly = kev.checked;
    hits = records.filter(function (r) {
      if (!ps[r.p]) return false;
      if (kevOnly && !r.v) return false;
      if (f && r.d < f) return false;
      if (t && r.d > t) return false;
      for (var i = 0; i < words.length; i++) if (r._text.indexOf(words[i]) < 0) return false;
      return true;
    });
    // 新しい日付順、同じ日の中は優先度順（同じ優先度の中は data の並び＝重要度順のまま）
    hits.sort(function (a, b) {
      return a.d !== b.d ? (a.d < b.d ? 1 : -1) : (ORDER[a.p] - ORDER[b.p]) || (a._i - b._i);
    });
    tbody.innerHTML = "";
    shown = 0;
    showMore();
    status.textContent = hits.length
      ? hits.length + " 件見つかりました（全 " + records.length + " 件中）"
      : "条件に合う項目はありません（全 " + records.length + " 件中）";
    table.hidden = !hits.length;
    saveUrl();
  }

  function row(r) {
    // ニュースの話題（r.n）は key が内部の ID なので、「ニュース」と表示する
    var label = r.n ? "📰 ニュース" : r.k + (r.c.length > 1 || (r.c.length === 1 && r.c[0] !== r.k) ? "（" + r.c.join(", ") + "）" : "");
    var src = r.s.map(function (s) { return s === "kev" ? "🚨KEV" : SRC[s]; });
    if (r.v && r.s.indexOf("kev") < 0) src.unshift("🚨KEV掲載済み");
    var notes = r.e != null ? '<br><small>EPSS ' + r.e.toFixed(1) + "%</small>" : "";
    return "<tr><td>" + r.d + "</td><td>" + BADGE[r.p] + "</td>" +
      '<td><a href="reports/' + r.d + ".html#" + encodeURIComponent(r.k.toLowerCase()) + '">' + esc(label) + "</a></td>" +
      "<td>" + esc(r.t) + notes + "</td><td>" + src.join(" ・ ") + "</td></tr>";
  }

  function showMore() {
    var html = "";
    var end = Math.min(shown + PAGE, hits.length);
    for (var i = shown; i < end; i++) html += row(hits[i]);
    tbody.insertAdjacentHTML("beforeend", html);
    shown = end;
    more.hidden = shown >= hits.length;
  }

  function saveUrl() {
    var p = new URLSearchParams();
    if (q.value.trim()) p.set("q", q.value.trim());
    if (from.value) p.set("from", from.value);
    if (to.value) p.set("to", to.value);
    if (kev.checked) p.set("kev", "1");
    var off = [];
    for (var i = 0; i < prios.length; i++) if (!prios[i].checked) off.push(prios[i].value || "none");
    if (off.length) p.set("hide", off.join(","));
    var s = p.toString();
    history.replaceState(null, "", location.pathname + (s ? "?" + s : ""));
  }

  function loadUrl() {
    var p = new URLSearchParams(location.search);
    q.value = p.get("q") || "";
    from.value = p.get("from") || "";
    to.value = p.get("to") || "";
    kev.checked = p.get("kev") === "1";
    var off = (p.get("hide") || "").split(",");
    for (var i = 0; i < prios.length; i++) prios[i].checked = off.indexOf(prios[i].value || "none") < 0;
  }

  var timer = null;
  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(run, 150);
  }

  fetch("assets/search-index.json")
    .then(function (res) {
      if (!res.ok) throw new Error(res.status);
      return res.json();
    })
    .then(function (data) {
      records = data;
      records.forEach(function (r, i) {
        r._i = i;
        r._text = norm([r.k, r.c.join(" "), r.t, r.x].join(" "));
      });
      if (records.length) {
        var latest = records[0].d, oldest = records[records.length - 1].d;
        [from, to].forEach(function (el) { el.min = oldest; el.max = latest; });
        form.querySelectorAll("button[data-days]").forEach(function (b) {
          b.addEventListener("click", function () {
            var days = +b.getAttribute("data-days");
            from.value = days ? isoDaysAgo(latest, days) : "";
            to.value = "";
            run();
          });
        });
      }
      loadUrl();
      q.addEventListener("input", schedule);
      form.addEventListener("change", run);
      more.querySelector("button").addEventListener("click", showMore);
      run();
    })
    .catch(function (e) {
      status.textContent = "検索データを読み込めませんでした（" + e.message + "）。";
    });
})();
