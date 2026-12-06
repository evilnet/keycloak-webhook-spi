"""A minimal Keycloak admin-API client for the tools in this directory.  Standard library only."""
import json
import time
import urllib.error
import urllib.parse
import urllib.request


class Session:
    """A minimal admin-API client, JSON in and out, logged in as an admin of the master realm.

    An admin token lives briefly (the master realm's default is 60 s), so the session logs in again
    shortly before the token's `expires_in` runs out, and once more when a request answers 401
    (then it retries that request once).  A connection failure raises OSError (urllib's URLError);
    an HTTP refusal or a reply that is not JSON raises RuntimeError.
    """

    def __init__(self, url, user, password, opener=None, clock=time.monotonic):
        self.url = url.rstrip("/")
        self._user = user
        self._password = password
        self._open = opener or urllib.request.urlopen
        self._clock = clock
        self._token = None
        self._renew_at = None
        self.login()

    def login(self):
        data = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                       "username": self._user, "password": self._password}).encode()
        req = urllib.request.Request(self.url + "/realms/master/protocol/openid-connect/token", data=data)
        try:
            with self._open(req) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError("admin login failed: HTTP %d" % e.code)
        try:
            reply = json.loads(raw)
            token = reply["access_token"]
        except (ValueError, KeyError, TypeError):
            raise RuntimeError("admin login failed: the token endpoint's reply is not a token")
        expires_in = reply.get("expires_in")
        self._token = token
        if isinstance(expires_in, (int, float)) and expires_in > 0:
            # Renew 10 s early, or half-way through a token that lives under 20 s.
            self._renew_at = self._clock() + expires_in - min(10, expires_in / 2)
        else:
            self._renew_at = None

    def _send(self, method, path, data):
        req = urllib.request.Request(self.url + path, data=data, method=method, headers={
            "Authorization": "Bearer " + self._token, "Content-Type": "application/json"})
        try:
            with self._open(req) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def request(self, method, path, body=None, ok=(200, 201, 204)):
        if self._renew_at is not None and self._clock() >= self._renew_at:
            self.login()
        data = None if body is None else json.dumps(body).encode()
        status, raw = self._send(method, path, data)
        if status == 401:
            self.login()
            status, raw = self._send(method, path, data)
        if status not in ok:
            raise RuntimeError("%s %s: HTTP %d" % (method, path, status))
        try:
            return status, (json.loads(raw) if raw else None)
        except ValueError:
            raise RuntimeError("%s %s: the reply is not JSON" % (method, path))
