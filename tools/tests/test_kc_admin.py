import io
import json
import os
import sys
import unittest
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from kc_admin import Session  # noqa: E402

TOKEN_PATH = "/realms/master/protocol/openid-connect/token"


class _Response:
    def __init__(self, status, body):
        self.status = status
        self._raw = body if isinstance(body, bytes) else json.dumps(body).encode()

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeKeycloak:
    """A stub opener: the token endpoint hands out numbered tokens; other requests are answered by `answer`."""

    def __init__(self, expires_in=60, answer=None):
        self.expires_in = expires_in
        self.logins = 0
        self.calls = []   # (method, path, token)
        self.answer = answer or (lambda method, path, token: (200, {"ok": True}))

    def __call__(self, req):
        path = req.full_url.split("http://kc.test", 1)[1]
        if path == TOKEN_PATH:
            self.logins += 1
            return _Response(200, {"access_token": "t%d" % self.logins, "expires_in": self.expires_in})
        token = req.get_header("Authorization")[len("Bearer "):]
        self.calls.append((req.get_method(), path, token))
        status, body = self.answer(req.get_method(), path, token)
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "refused", {}, io.BytesIO(b""))
        return _Response(status, body)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class SessionRelogin(unittest.TestCase):
    def test_a_401_logs_in_again_and_retries_the_request_once(self):
        kc = FakeKeycloak(answer=lambda m, p, token: (401, None) if token == "t1" else (200, {"ok": True}))
        s = Session("http://kc.test", "admin", "pw", opener=kc)
        self.assertEqual(s.request("GET", "/admin/realms/r"), (200, {"ok": True}))
        self.assertEqual(kc.logins, 2)
        self.assertEqual([c[2] for c in kc.calls], ["t1", "t2"])

    def test_a_second_401_is_an_error_not_a_loop(self):
        kc = FakeKeycloak(answer=lambda m, p, token: (401, None))
        s = Session("http://kc.test", "admin", "pw", opener=kc)
        with self.assertRaisesRegex(RuntimeError, "HTTP 401"):
            s.request("GET", "/admin/realms/r")
        self.assertEqual(kc.logins, 2)
        self.assertEqual(len(kc.calls), 2)

    def test_logs_in_again_before_the_token_expires(self):
        kc = FakeKeycloak(expires_in=60)
        clock = Clock()
        s = Session("http://kc.test", "admin", "pw", opener=kc, clock=clock)
        s.request("GET", "/a")
        clock.now += 30
        s.request("GET", "/b")
        self.assertEqual(kc.logins, 1)
        clock.now += 25   # 55 s after the login: within the margin before expires_in runs out
        s.request("GET", "/c")
        self.assertEqual(kc.logins, 2)
        self.assertEqual([c[2] for c in kc.calls], ["t1", "t1", "t2"])

    def test_a_long_run_never_sees_a_401(self):
        clock = Clock()
        issued = {}

        def answer(method, path, token):   # a token is good for 60 s after it was issued
            return (401, None) if clock.now - issued[token] >= 60 else (200, {"ok": True})

        kc = FakeKeycloak(expires_in=60, answer=answer)
        real = kc.__call__

        def opener(req):
            r = real(req)
            if req.full_url.endswith(TOKEN_PATH):
                issued["t%d" % kc.logins] = clock.now
            return r

        s = Session("http://kc.test", "admin", "pw", opener=opener, clock=clock)
        for _ in range(100):
            clock.now += 7
            self.assertEqual(s.request("GET", "/x")[0], 200)
        self.assertTrue(all(token in issued for _, _, token in kc.calls))
        self.assertEqual(len(kc.calls), 100)   # no request needed a retry

    def test_a_response_that_is_not_json_is_a_runtime_error(self):
        kc = FakeKeycloak(answer=lambda m, p, t: (200, b"<html>"))
        s = Session("http://kc.test", "admin", "pw", opener=kc)
        with self.assertRaisesRegex(RuntimeError, "not JSON"):
            s.request("GET", "/x")



class Redirects(unittest.TestCase):
    """A real local server: the first path redirects, the second records what it was sent."""

    def test_a_redirect_is_not_followed_so_the_token_goes_nowhere_else(self):
        import http.server
        import threading
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = json.dumps({"access_token": "secret-token", "expires_in": 60}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/elsewhere":
                    seen.append(self.headers.get("Authorization"))
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"{}")
                else:
                    self.send_response(302)
                    self.send_header("Location", "/elsewhere")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            s = Session("http://127.0.0.1:%d" % server.server_address[1], "admin", "pw")
            with self.assertRaisesRegex(RuntimeError, "HTTP 302"):
                s.request("GET", "/admin/realms/r")
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(seen, [])   # the redirect target was never asked, so it never saw the token


class PlainHttp(unittest.TestCase):
    def test_https_and_this_machine_are_fine(self):
        import kc_admin
        for url in ("https://kc.example.org", "http://localhost:8080", "http://LOCALHOST", "http://127.0.0.1:8080",
                    "http://127.8.9.1", "http://[::1]:8080", "http://kc.localhost"):
            self.assertIsNone(kc_admin.plain_http_problem(url), url)

    def test_plain_http_elsewhere_and_other_schemes_are_a_problem(self):
        import kc_admin
        for url in ("http://kc.example.org", "http://10.0.0.5:8080", "http://localhost.example.org", "ftp://localhost", "kc.example.org"):
            self.assertIsNotNone(kc_admin.plain_http_problem(url), url)


if __name__ == "__main__":
    unittest.main()
