// 表の見出しをクリックすると、その列で並べ替える（もう一度クリックで逆順）。
// セル内に data-sort 属性を持つ要素があれば、その値で並べる（例: 優先度は 緊急=0, 高=1, 中=2, 低=3）。
// それ以外は、数値として読めれば数値で、読めなければ文字列（CVE 番号などは数字の大小を考慮）で並べる。
(function () {
  "use strict";

  function sortKey(cell) {
    var el = cell.querySelector("[data-sort]");
    var raw = el ? el.getAttribute("data-sort") : cell.textContent.trim();
    var num = parseFloat(raw);
    return { raw: raw, num: isNaN(num) || !/^-?\d/.test(raw) ? null : num };
  }

  function isEmpty(k) {
    return k.raw === "" || k.raw === "-";
  }

  // 値のないもの（"-" や空欄）は、昇順でも降順でも最後に置く
  function compare(a, b, asc) {
    if (isEmpty(a) !== isEmpty(b)) return isEmpty(a) ? 1 : -1;
    var c;
    if (a.num !== null && b.num !== null) c = a.num - b.num;
    else if (a.num !== null) c = -1;
    else if (b.num !== null) c = 1;
    else c = a.raw.localeCompare(b.raw, "ja", { numeric: true });
    return asc ? c : -c;
  }

  function makeSortable(table) {
    var thead = table.tHead;
    var tbody = table.tBodies[0];
    if (!thead || !tbody || tbody.rows.length < 2) return;
    var headers = thead.rows[0].cells;
    Array.prototype.forEach.call(headers, function (th, col) {
      th.style.cursor = "pointer";
      th.title = "クリックで並べ替え";
      th.setAttribute("role", "button");
      th.setAttribute("aria-sort", "none");
      th.addEventListener("click", function () {
        var asc = th.getAttribute("aria-sort") !== "ascending";
        Array.prototype.forEach.call(headers, function (h) {
          h.setAttribute("aria-sort", "none");
          h.textContent = h.textContent.replace(/ [▲▼]$/, "");
        });
        th.setAttribute("aria-sort", asc ? "ascending" : "descending");
        th.textContent += asc ? " ▲" : " ▼";
        var rows = Array.prototype.slice.call(tbody.rows);
        rows.sort(function (r1, r2) {
          return compare(sortKey(r1.cells[col]), sortKey(r2.cells[col]), asc);
        });
        rows.forEach(function (r) { tbody.appendChild(r); });
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    Array.prototype.forEach.call(document.querySelectorAll("table"), makeSortable);
  });
})();
