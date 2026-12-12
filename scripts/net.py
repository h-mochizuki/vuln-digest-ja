"""HTTP の取得。一時的な失敗（接続エラー・タイムアウト・5xx・429 など）は、間隔を空けて再試行する。

404 などの再試行しても変わらない失敗は、すぐにそのまま例外を投げる（呼び出し側が「まだない」と判断するため）。
"""
from __future__ import annotations

import http.client
import sys
import time
import urllib.error
import urllib.request

ATTEMPTS = 3           # 最初の1回を含む試行回数
BACKOFF = (5, 15)      # 2回目・3回目の前に待つ秒数
MAX_RETRY_AFTER = 60   # Retry-After に従って待つ上限（秒）
sleep = time.sleep     # テストで差し替える


def retry_delay(err: Exception, attempt: int) -> float | None:
    """再試行するなら待つ秒数、しないなら None。attempt は失敗した試行の番号（1始まり）。"""
    if attempt >= ATTEMPTS:
        return None
    base = BACKOFF[min(attempt - 1, len(BACKOFF) - 1)]
    if isinstance(err, urllib.error.HTTPError):
        retry_after = err.headers.get("Retry-After") if err.headers else None
        # 429・5xx と、GitHub の二次レート制限（403 に Retry-After が付く）だけを再試行する
        if not (err.code == 429 or err.code >= 500 or (err.code == 403 and retry_after)):
            return None
        if retry_after and retry_after.strip().isdigit():
            return min(max(int(retry_after), base), MAX_RETRY_AFTER)
        return base
    if isinstance(err, (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError)):
        return base
    return None


def get(url: str, headers: dict | None = None, timeout: float = 60) -> tuple[bytes, dict]:
    """url を取得し、(本文, レスポンスヘッダ) を返す。"""
    req = urllib.request.Request(url, headers=headers or {})
    attempt = 0
    while True:
        attempt += 1
        try:
            with urllib.request.urlopen(req, timeout=timeout) as res:
                return res.read(), dict(res.headers)
        except Exception as e:  # noqa: BLE001  再試行するかは retry_delay で決める
            delay = retry_delay(e, attempt)
            if delay is None:
                raise
            print(f"[warn] 取得に失敗しました（{attempt}/{ATTEMPTS}回目、{delay:.0f}秒後に再試行）: {url}: "
                  f"{type(e).__name__}: {e}", file=sys.stderr)
            sleep(delay)
