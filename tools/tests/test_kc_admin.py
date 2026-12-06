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



if __name__ == "__main__":
    unittest.main()
