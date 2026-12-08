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
import kc_admin  # noqa: E402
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
        path = req.full_url.split("https://kc.test", 1)[1]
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
                mock.patch.object(irc_realm_setup, "ensure_required_action"), \
                mock.patch.object(irc_realm_setup, "ensure_certfp_attribute"), \
                mock.patch.object(irc_realm_setup, "ensure_event_listener"), \
                mock.patch.object(irc_realm_setup, "apply_flows"), \
                mock.patch.object(irc_realm_setup, "drop_legacy_scram_attributes", return_value=(3, 1)), \
                mock.patch.dict(os.environ, {"KC_PW": "pw"}):
            self.assertEqual(irc_realm_setup.main(
                ["--url", "https://kc.test", "--realm", "r", "--admin-user", "a", "--admin-pass-env", "KC_PW",
                 "--drop-legacy-scram-attributes"]), 1)


class ConnectionErrors(unittest.TestCase):
    def run_main(self, opener):
        err = io.StringIO()
        with mock.patch.object(kc_admin, "_default_opener", lambda: opener), \
                mock.patch.dict(os.environ, {"KC_PW": "pw"}), contextlib.redirect_stderr(err):
            status = irc_realm_setup.main(["--url", "https://kc.test", "--realm", "r", "--admin-user", "a",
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


class PlainHttp(unittest.TestCase):
    def test_plain_http_to_another_host_is_refused_before_the_password_is_sent(self):
        err = io.StringIO()
        with mock.patch.object(irc_realm_setup, "Session") as session, \
                mock.patch.dict(os.environ, {"KC_PW": "pw"}), contextlib.redirect_stderr(err):
            status = irc_realm_setup.main(["--url", "http://kc.example.org", "--realm", "r", "--admin-user", "a",
                                           "--admin-pass-env", "KC_PW", "--show-flows"])
        self.assertEqual(status, 2)
        self.assertIn("in clear", err.getvalue())
        self.assertFalse(session.called)


class ProvidersPreflight(unittest.TestCase):
    def run_main(self, kc):
        err = io.StringIO()
        with mock.patch.object(kc_admin, "_default_opener", lambda: kc), \
                mock.patch.dict(os.environ, {"KC_PW": "pw"}), contextlib.redirect_stderr(err):
            status = irc_realm_setup.main(["--url", "https://kc.test", "--realm", "r", "--admin-user", "a",
                                           "--admin-pass-env", "KC_PW"])
        return status, err.getvalue()

    def test_a_keycloak_without_the_jar_is_refused_before_anything_else(self):
        kc = FakeKeycloak(answer=lambda method, path, token: (200, _serverinfo(
            authenticator=["direct-grant-validate-password"])))
        status, err = self.run_main(kc)
        self.assertEqual(status, 1)
        self.assertEqual([(m, p) for m, p, _ in kc.calls], [("GET", "/admin/serverinfo")])
        self.assertEqual(len(err.strip().splitlines()), 1)
        for provider in ("irc-account-state", "irc-credential-sync", "irc-ecdsa-enroll", "irc-certfp-mirror"):
            self.assertIn(provider, err)

    def test_a_jar_missing_one_provider_names_only_that_one(self):
        kc = FakeKeycloak(answer=lambda method, path, token: (200, _serverinfo(
            **{"password-policy": ["scramSha256"], "authenticator": ["irc-account-state", "irc-credential-sync"],
               "irc-scram-policy-hook": ["module"], "irc-login-step-hook": ["irc-account-state", "irc-credential-sync"],
               "required-action": [], "eventsListener": ["irc-certfp-mirror"],
               "credential": ["irc-scram-sha256", "irc-certfp", "irc-ecdsa-pubkey"]})))
        status, err = self.run_main(kc)
        self.assertEqual(status, 1)
        self.assertIn("irc-ecdsa-enroll", err)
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


def _step(provider, level=0, requirement="REQUIRED", flow=False, config=None):
    e = {"providerId": None if flow else provider, "displayName": provider, "level": level,
         "requirement": requirement, "authenticationFlow": flow}
    if config:
        e["authenticationConfig"] = config
    return e


BROWSER = [_step("auth-cookie", requirement="ALTERNATIVE"),
           _step("identity-provider-redirector", requirement="ALTERNATIVE", config="cfg-1"),
           _step("forms", requirement="ALTERNATIVE", flow=True),
           _step("auth-username-password-form", level=1),
           _step("Browser - Conditional 2FA", level=1, requirement="CONDITIONAL", flow=True),
           _step("conditional-user-configured", level=2),
           _step("auth-otp-form", level=2, requirement="ALTERNATIVE")]
DIRECT = [_step("direct-grant-validate-username"), _step("direct-grant-validate-password"),
          _step("Direct Grant - Conditional OTP", requirement="CONDITIONAL", flow=True),
          _step("conditional-user-configured", level=1), _step("direct-grant-validate-otp", level=1)]
# A custom browser flow: the password form is one of two alternatives at its level.
PASSWORDLESS = [_step("auth-cookie", requirement="ALTERNATIVE"),
                _step("login", requirement="ALTERNATIVE", flow=True),
                _step("auth-username-password-form", level=1, requirement="ALTERNATIVE"),
                _step("webauthn-authenticator-passwordless", level=1, requirement="ALTERNATIVE")]


class PlacementCheck(unittest.TestCase):
    """Whether the IRC steps can go into a flow without changing what the flow's other steps do."""

    def problem(self, executions, password_step, placement):
        return irc_realm_setup.placement_problem(executions, password_step, placement)

    def test_the_built_in_flows_are_fine(self):
        self.assertIsNone(self.problem(BROWSER, "auth-username-password-form", irc_realm_setup.AFTER_PASSWORD))
        self.assertIsNone(self.problem(DIRECT, "direct-grant-validate-password", irc_realm_setup.LAST))

    def test_a_password_form_among_alternatives_is_a_problem_naming_them(self):
        problem = self.problem(PASSWORDLESS, "auth-username-password-form", irc_realm_setup.AFTER_PASSWORD)
        self.assertIn("ALTERNATIVE", problem)
        self.assertIn("webauthn-authenticator-passwordless", problem)
        self.assertIn("auth-username-password-form", problem)

    def test_a_disabled_sibling_does_not_count(self):
        flow = [_step("auth-username-password-form"), _step("auth-otp-form", requirement="DISABLED")]
        self.assertIsNone(self.problem(flow, "auth-username-password-form", irc_realm_setup.AFTER_PASSWORD))
        flow = DIRECT + [_step("some-old-step", requirement="DISABLED")]
        self.assertIsNone(self.problem(flow, "direct-grant-validate-password", irc_realm_setup.LAST))

    def test_an_alternative_at_the_top_of_a_direct_grant_flow_is_a_problem(self):
        flow = [_step("direct-grant-validate-password", requirement="ALTERNATIVE"),
                _step("custom-token-check", requirement="ALTERNATIVE")]
        problem = self.problem(flow, "direct-grant-validate-password", irc_realm_setup.LAST)
        self.assertIn("ALTERNATIVE", problem)
        self.assertIn("custom-token-check", problem)

    def test_a_level_that_already_has_a_required_step_is_not_changed_by_another(self):
        # Keycloak already skips these alternatives: a second REQUIRED step changes nothing.
        flow = [_step("direct-grant-validate-username"),
                _step("direct-grant-validate-password", requirement="ALTERNATIVE"),
                _step("custom-token-check", requirement="ALTERNATIVE")]
        self.assertIsNone(self.problem(flow, "direct-grant-validate-password", irc_realm_setup.LAST))

    def test_an_irc_step_already_there_does_not_hide_the_problem(self):
        flow = PASSWORDLESS[:3] + [_step("irc-credential-sync", level=1)] + PASSWORDLESS[3:]
        self.assertIsNotNone(irc_realm_setup.placement_problem(
            flow, "auth-username-password-form", irc_realm_setup.AFTER_PASSWORD, ignore=("irc-credential-sync",)))

    def test_an_alternative_below_the_top_of_a_direct_grant_flow_is_fine(self):
        # The IRC steps go last at the top level; alternatives inside a sub-flow are not their siblings.
        flow = [_step("direct-grant-validate-username"), _step("direct-grant-validate-password"),
                _step("second factor", requirement="CONDITIONAL", flow=True),
                _step("direct-grant-validate-otp", level=1, requirement="ALTERNATIVE"),
                _step("custom-otp", level=1, requirement="ALTERNATIVE")]
        self.assertIsNone(self.problem(flow, "direct-grant-validate-password", irc_realm_setup.LAST))

    def test_two_password_steps_are_a_problem(self):
        flow = BROWSER + [_step("other login", requirement="ALTERNATIVE", flow=True),
                          _step("auth-username-password-form", level=1)]
        problem = self.problem(flow, "auth-username-password-form", irc_realm_setup.AFTER_PASSWORD)
        self.assertIn("2", problem)
        self.assertIn("auth-username-password-form", problem)


class ReadOnlyKeycloak:
    """Answers the admin API's GETs for a realm's flows and clients; anything else is a test failure."""

    def __init__(self, bindings, flows, clients=(), built_in=("browser", "direct grant")):
        self.bindings, self.flows, self.clients, self.built_in = bindings, flows, list(clients), built_in
        self.calls = []

    def request(self, method, path, body=None, ok=(200, 201, 204)):
        self.calls.append((method, path))
        assert method == "GET", (method, path)
        if path.endswith("/authentication/flows"):
            return 200, [{"id": "id-" + a, "alias": a, "builtIn": a in self.built_in} for a in self.flows]
        if path.endswith("/executions"):
            return 200, self.flows[urllib.parse.unquote(path.split("/flows/")[1].rsplit("/", 1)[0])]
        if "/clients?" in path:
            first = int(path.split("first=")[1].split("&")[0])
            return 200, self.clients[first:first + 100]
        return 200, dict(self.bindings)


class RefusesAFlowItWouldChange(unittest.TestCase):
    def test_a_password_form_among_alternatives_is_refused_before_any_write(self):
        kc = ReadOnlyKeycloak({"browserFlow": "passwordless", "directGrantFlow": "direct grant"},
                              {"passwordless": PASSWORDLESS, "direct grant": DIRECT})
        with self.assertRaises(RuntimeError) as raised:
            irc_realm_setup.plan_flows(kc, "r")   # ReadOnlyKeycloak fails the test on anything but a GET
        message = str(raised.exception)
        self.assertIn("passwordless", message)
        self.assertIn("ALTERNATIVE", message)
        self.assertIn("--show-flows", message)

    def test_the_built_in_flows_are_planned(self):
        kc = ReadOnlyKeycloak({"browserFlow": "browser", "directGrantFlow": "direct grant"},
                              {"browser": BROWSER, "direct grant": DIRECT})
        self.assertEqual([entry[0] for entry in irc_realm_setup.plan_flows(kc, "r")],
                         ["irc direct grant", "irc browser"])


class ShowFlows(unittest.TestCase):
    def show(self, kc):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            irc_realm_setup.show_flows(kc, "r")
        return out.getvalue()

    def test_it_prints_each_bound_flow_as_a_tree_and_only_reads(self):
        kc = ReadOnlyKeycloak({"browserFlow": "browser", "directGrantFlow": "direct grant"},
                              {"browser": BROWSER, "direct grant": DIRECT})
        lines = self.show(kc).splitlines()
        i = lines.index('browserFlow: "browser" (built-in)')
        self.assertEqual(lines[i + 1:i + 8], [
            "  ALTERNATIVE  auth-cookie",
            "  ALTERNATIVE  identity-provider-redirector  [configured]",
            '  ALTERNATIVE  sub-flow "forms"',
            "    REQUIRED     auth-username-password-form",
            '    CONDITIONAL  sub-flow "Browser - Conditional 2FA"',
            "      REQUIRED     conditional-user-configured",
            "      ALTERNATIVE  auth-otp-form",
        ])
        self.assertIn('directGrantFlow: "direct grant" (built-in)', lines)
        self.assertTrue(all(method == "GET" for method, _ in kc.calls))
        self.assertNotIn("cfg-1", "\n".join(lines))   # a step's configuration is never printed, only that it has one

    def test_it_says_where_the_irc_steps_would_go_and_when_they_cannot(self):
        fine = self.show(ReadOnlyKeycloak({"browserFlow": "browser", "directGrantFlow": "direct grant"},
                                          {"browser": BROWSER, "direct grant": DIRECT}))
        self.assertIn("IRC steps: can be placed", fine)
        self.assertNotIn("cannot be placed", fine)
        custom = self.show(ReadOnlyKeycloak({"browserFlow": "passwordless", "directGrantFlow": "direct grant"},
                                            {"passwordless": PASSWORDLESS, "direct grant": DIRECT}))
        self.assertIn('browserFlow: "passwordless" (custom)', custom)
        self.assertIn("IRC steps: cannot be placed", custom)
        self.assertIn("webauthn-authenticator-passwordless", custom)

    def test_it_lists_clients_that_override_a_flow_with_that_flow(self):
        clients = [{"clientId": "account", "authenticationFlowBindingOverrides": {}},
                   {"clientId": "ircd", "authenticationFlowBindingOverrides": {"direct_grant": "id-ircd grant"}}]
        kc = ReadOnlyKeycloak({"browserFlow": "browser", "directGrantFlow": "direct grant"},
                              {"browser": BROWSER, "direct grant": DIRECT,
                               "ircd grant": [_step("direct-grant-validate-username"),
                                              _step("direct-grant-validate-password")]}, clients)
        text = self.show(kc)
        self.assertIn('client "ircd" overrides direct_grant: "ircd grant" (custom)', text)
        self.assertNotIn('client "account"', text)
        after = text[text.index('client "ircd"'):].splitlines()
        self.assertEqual(after[1:3], ["  REQUIRED     direct-grant-validate-username",
                                      "  REQUIRED     direct-grant-validate-password"])

    def test_no_override_is_said_plainly(self):
        text = self.show(ReadOnlyKeycloak({"browserFlow": "browser", "directGrantFlow": "direct grant"},
                                          {"browser": BROWSER, "direct grant": DIRECT}))
        self.assertIn("No client overrides a flow.", text)


if __name__ == "__main__":
    unittest.main()
