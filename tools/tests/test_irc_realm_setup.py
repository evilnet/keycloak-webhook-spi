import contextlib
import io
import json
import os
import sys
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import irc_realm_setup  # noqa: E402
from irc_realm_setup import drop_legacy_scram_attributes  # noqa: E402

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


class FakeSession:
    """Answers drop_legacy_scram_attributes' admin-API calls; the PUT for user ids in `refuse` is refused."""

    def __init__(self, users, refuse=()):
        self.users = users
        self.refuse = set(refuse)
        self.put = []

    def request(self, method, path, body=None, ok=(200, 201, 204)):
        if path.endswith("/users/profile"):
            return 200, {"unmanagedAttributePolicy": "ADMIN_EDIT"}
        if "/users?" in path:
            first = int(path.split("first=")[1].split("&")[0])
            return 200, self.users[first:first + 2]
        uid = path.rsplit("/", 1)[1]
        if method == "GET":
            return 200, dict(next(u for u in self.users if u["id"] == uid))
        if uid in self.refuse:
            raise RuntimeError("%s %s: HTTP 400" % (method, path))
        self.put.append(uid)
        return 204, None


class DropLegacyAttributes(unittest.TestCase):
    def test_a_refused_user_is_counted_and_the_run_goes_on(self):
        legacy = {"scram_sha256_salt": ["x"], "keep": ["y"]}
        users = [{"id": "a", "username": "a", "attributes": legacy},
                 {"id": "b", "username": "b", "attributes": legacy},
                 {"id": "c", "username": "c", "attributes": {"keep": ["y"]}},
                 {"id": "d", "username": "d", "attributes": legacy}]
        s = FakeSession(users, refuse={"b"})
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(drop_legacy_scram_attributes(s, "r"), (2, 1))
        self.assertEqual(s.put, ["a", "d"])
        self.assertIn("removed legacy SCRAM attributes from 2 user(s)", out.getvalue())
        self.assertIn("failed for 1 user(s)", out.getvalue())
        self.assertIn("user b", err.getvalue())

    def test_main_exits_1_when_a_user_failed(self):
        with mock.patch.object(irc_realm_setup, "Session"), \
                mock.patch.object(irc_realm_setup, "check_providers"), \
                mock.patch.object(irc_realm_setup, "plan_flows"), \
                mock.patch.object(irc_realm_setup, "ensure_role"), \
                mock.patch.object(irc_realm_setup, "apply_flows"), \
                mock.patch.object(irc_realm_setup, "drop_legacy_scram_attributes", return_value=(3, 1)), \
                mock.patch.dict(os.environ, {"KC_PW": "pw"}):
            self.assertEqual(irc_realm_setup.main(
                ["--url", "http://kc.test", "--realm", "r", "--admin-user", "a", "--admin-pass-env", "KC_PW",
                 "--drop-legacy-scram-attributes"]), 1)


class ConnectionErrors(unittest.TestCase):
    def run_main(self, opener):
        err = io.StringIO()
        with mock.patch.object(irc_realm_setup.urllib.request, "urlopen", opener), \
                mock.patch.dict(os.environ, {"KC_PW": "pw"}), contextlib.redirect_stderr(err):
            status = irc_realm_setup.main(["--url", "http://kc.test", "--realm", "r", "--admin-user", "a",
                                           "--admin-pass-env", "KC_PW"])
        return status, err.getvalue()

    def test_an_unreachable_keycloak_is_one_clean_message(self):
        def refuse(req):
            raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
        status, err = self.run_main(refuse)
        self.assertEqual(status, 1)
        self.assertNotIn("Traceback", err)
        self.assertEqual(len(err.strip().splitlines()), 1)
        self.assertTrue(err.startswith("error: "))

    def test_a_reply_that_is_not_json_is_one_clean_message(self):
        def html(req):
            return _Response(200, b"<html>proxy error</html>")
        status, err = self.run_main(html)
        self.assertEqual(status, 1)
        self.assertNotIn("Traceback", err)
        self.assertEqual(len(err.strip().splitlines()), 1)


def _serverinfo(**providers):
    """A /admin/serverinfo reply listing the given providers per SPI."""
    return {"providers": {spi: {"providers": {name: {} for name in names}} for spi, names in providers.items()}}


class ProvidersPreflight(unittest.TestCase):
    def run_main(self, kc):
        err = io.StringIO()
        with mock.patch.object(irc_realm_setup.urllib.request, "urlopen", kc), \
                mock.patch.dict(os.environ, {"KC_PW": "pw"}), contextlib.redirect_stderr(err):
            status = irc_realm_setup.main(["--url", "http://kc.test", "--realm", "r", "--admin-user", "a",
                                           "--admin-pass-env", "KC_PW"])
        return status, err.getvalue()

    def test_a_keycloak_without_the_jar_is_refused_before_anything_else(self):
        kc = FakeKeycloak(answer=lambda method, path, token: (200, _serverinfo(
            authenticator=["direct-grant-validate-password"])))
        status, err = self.run_main(kc)
        self.assertEqual(status, 1)
        self.assertEqual([(m, p) for m, p, _ in kc.calls], [("GET", "/admin/serverinfo")])
        self.assertEqual(len(err.strip().splitlines()), 1)
        for provider in ("irc-account-state", "irc-credential-sync", "irc-scram-sha256"):
            self.assertIn(provider, err)

    def test_a_jar_missing_one_provider_names_only_that_one(self):
        kc = FakeKeycloak(answer=lambda method, path, token: (200, _serverinfo(
            **{"password-policy": ["scramSha256"], "authenticator": ["irc-account-state", "irc-credential-sync"],
               "irc-scram-policy-hook": ["module"], "irc-login-step-hook": ["irc-account-state", "irc-credential-sync"],
               "credential": []})))
        status, err = self.run_main(kc)
        self.assertEqual(status, 1)
        self.assertIn("irc-scram-sha256", err)
        self.assertNotIn("irc-account-state", err)

    def test_the_shim_jar_alone_is_refused_naming_the_webhook_jars_hooks(self):
        kc = FakeKeycloak(answer=lambda method, path, token: (200, _serverinfo(
            **{"password-policy": ["scramSha256"], "authenticator": ["irc-account-state", "irc-credential-sync"]})))
        status, err = self.run_main(kc)
        self.assertEqual(status, 1)
        self.assertEqual([(m, p) for m, p, _ in kc.calls], [("GET", "/admin/serverinfo")])
        for hook in ("irc-scram-policy-hook/module", "irc-login-step-hook/irc-account-state",
                     "irc-login-step-hook/irc-credential-sync", "irc-scram-sha256"):
            self.assertIn(hook, err)
        self.assertNotIn("scramSha256", err)
        self.assertIn("both jars", err)


class PlanAnUnboundCopy(unittest.TestCase):
    """plan_flows with a flow of the copy's name that the realm does not bind."""

    @staticmethod
    def step(provider, level=0, requirement="REQUIRED", flow=False):
        return {"providerId": None if flow else provider, "displayName": provider, "level": level,
                "requirement": requirement, "authenticationFlow": flow}

    def session(self, direct_copy):
        step = self.step
        bound = {"direct grant": [step("direct-grant-validate-username"), step("direct-grant-validate-password"),
                                  step("Direct Grant - Conditional OTP", requirement="CONDITIONAL", flow=True),
                                  step("conditional-user-configured", level=1),
                                  step("direct-grant-validate-otp", level=1)],
                 "browser": [step("auth-username-password-form")],
                 "irc direct grant": direct_copy}

        class S:
            def request(self, method, path, body=None, ok=(200, 201, 204)):
                assert method == "GET", (method, path)
                if path.endswith("/authentication/flows"):
                    return 200, [{"alias": a} for a in bound]
                if path.endswith("/executions"):
                    return 200, bound[urllib.parse.unquote(path.split("/flows/")[1].rsplit("/", 1)[0])]
                return 200, {"directGrantFlow": "direct grant", "browserFlow": "browser"}
        return S(), bound

    def plan_of(self, direct_copy):
        s, _ = self.session(direct_copy)
        return {entry[0]: entry for entry in irc_realm_setup.plan_flows(s, "r")}

    def test_a_plain_copy_of_the_bound_flow_is_adopted_and_bound(self):
        _, bound = self.session([])
        copy = [dict(e, displayName="irc direct grant " + e["displayName"]) if e["authenticationFlow"] else dict(e)
                for e in bound["direct grant"]]
        entry = self.plan_of(copy)["irc direct grant"]
        self.assertIsNone(entry[5])      # nothing to copy
        self.assertTrue(entry[6])        # but the realm is to be bound to it

    def test_a_copy_with_some_irc_steps_already_in_is_adopted(self):
        _, bound = self.session([])
        copy = [dict(e) for e in bound["direct grant"]] + [self.step("irc-account-state", requirement="DISABLED")]
        self.assertTrue(self.plan_of(copy)["irc direct grant"][6])

    def test_a_flow_with_other_steps_is_refused(self):
        for other in ([], [self.step("direct-grant-validate-username")],
                      [dict(e, requirement="DISABLED") for e in self.session([])[1]["direct grant"]]):
            with self.assertRaises(RuntimeError) as raised:
                self.plan_of(other)
            self.assertIn("is not a copy of", str(raised.exception))



if __name__ == "__main__":
    unittest.main()
