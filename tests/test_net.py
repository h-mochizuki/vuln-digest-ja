"""HTTP の取得の再試行（手元に立てたサーバーで確かめる。外部には通信しない）。"""
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import helpers  # noqa: F401  scripts/ を import できるようにする

import net as N


class Handler(BaseHTTPRequestHandler):
    """server.plan の順に応答する。(ステータス, ヘッダ) の並び。最後の要素を使い続ける。"""

    def do_GET(self):  # noqa: N802
        plan = self.server.plan
        status, headers = plan.pop(0) if len(plan) > 1 else plan[0]
        self.server.calls += 1
        body = b"ok" if status == 200 else b"error"
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class GetTest(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.calls = 0
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/x"
        self.waits = []
        patcher = mock.patch.object(N, "sleep", self.waits.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        stderr = mock.patch("sys.stderr")  # 再試行の警告を出さない
        stderr.start()
        self.addCleanup(stderr.stop)

    def plan(self, *steps):
        self.server.plan = [(s, {}) if isinstance(s, int) else s for s in steps]

    def test_success(self):
        self.plan(200)
        body, _ = N.get(self.url)
        self.assertEqual((body, self.server.calls, self.waits), (b"ok", 1, []))

    def test_retries_server_errors(self):
        self.plan(503, 502, 200)
        body, _ = N.get(self.url)
        self.assertEqual((body, self.server.calls), (b"ok", 3))
        self.assertEqual(self.waits, list(N.BACKOFF))

    def test_gives_up_after_attempts(self):
        self.plan(500)
        with self.assertRaises(urllib.error.HTTPError) as cm:
            N.get(self.url)
        self.assertEqual(cm.exception.code, 500)
        self.assertEqual(self.server.calls, N.ATTEMPTS)

    def test_not_found_is_not_retried(self):
        self.plan(404)
        with self.assertRaises(urllib.error.HTTPError):
            N.get(self.url)
        self.assertEqual((self.server.calls, self.waits), (1, []))

    def test_forbidden_without_retry_after_is_not_retried(self):
        self.plan(403)
        with self.assertRaises(urllib.error.HTTPError):
            N.get(self.url)
        self.assertEqual(self.server.calls, 1)

    def test_rate_limit_follows_retry_after(self):
        self.plan((429, {"Retry-After": "30"}), (403, {"Retry-After": "999"}), 200)
        body, _ = N.get(self.url)
        self.assertEqual(body, b"ok")
        self.assertEqual(self.waits, [30, N.MAX_RETRY_AFTER])

    def test_connection_error_is_retried(self):
        self.server.server_close()  # 接続できない
        self.server.shutdown()
        with self.assertRaises(urllib.error.URLError):
            N.get(self.url, timeout=2)
        self.assertEqual(len(self.waits), N.ATTEMPTS - 1)


class RetryDelayTest(unittest.TestCase):
    def test_other_errors_are_not_retried(self):
        self.assertIsNone(N.retry_delay(ValueError("x"), 1))

    def test_timeout_is_retried(self):
        self.assertEqual(N.retry_delay(TimeoutError(), 1), N.BACKOFF[0])
        self.assertIsNone(N.retry_delay(TimeoutError(), N.ATTEMPTS))


if __name__ == "__main__":
    unittest.main()
