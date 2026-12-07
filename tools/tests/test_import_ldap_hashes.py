import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import import_ldap_hashes  # noqa: E402
from import_ldap_hashes import SEVERAL, parse_ldif, process_user, scheme_of, to_credential  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "sample.ldif")
MD5 = "{MD5}Xr4ilOzQ4PCOq3aQ0qbuaQ=="
SSHA = "{SSHA}uJDd0BIdJ9Z7yDCZNWdgYeb33+cBAgME"


class SchemeOf(unittest.TestCase):
    def test_schemes(self):
        self.assertEqual(scheme_of(MD5), "{MD5}")
        self.assertEqual(scheme_of("{ssha}uJDd0BIdJ9Z7yDCZNWdgYeb33+cBAgME"), "{SSHA}")
        self.assertEqual(scheme_of("{CRYPT}$1$abc"), "{CRYPT}")
        self.assertEqual(scheme_of("hunter2"), "(no scheme prefix)")


class ToCredential(unittest.TestCase):
    def test_md5_credential(self):
        c = to_credential(MD5)
        self.assertEqual(json.loads(c["credentialData"]), {"hashIterations": 1, "algorithm": "x3-md5"})
        self.assertEqual(json.loads(c["secretData"]), {"value": "Xr4ilOzQ4PCOq3aQ0qbuaQ==", "salt": ""})
        self.assertEqual(c["userLabel"], "ldap-import")
        self.assertEqual(c["type"], "password")

    def test_scheme_name_is_case_insensitive(self):
        self.assertEqual(to_credential("{md5}Xr4ilOzQ4PCOq3aQ0qbuaQ=="), to_credential(MD5))

    def test_ssha_credential_splits_digest_and_salt(self):
        c = to_credential(SSHA)
        self.assertEqual(json.loads(c["credentialData"]), {"hashIterations": 1, "algorithm": "ldap-ssha"})
        self.assertEqual(json.loads(c["secretData"]),
                         {"value": "uJDd0BIdJ9Z7yDCZNWdgYeb33+c=", "salt": "AQIDBA=="})
        self.assertEqual(c["userLabel"], "ldap-import")

    def test_unsupported(self):
        self.assertIsNone(to_credential("{CRYPT}$1$abc"))
        self.assertIsNone(to_credential("hunter2"))

    def test_malformed_md5(self):
        self.assertIsNone(to_credential("{MD5}AAAA"))            # decodes to 3 bytes
        self.assertIsNone(to_credential("{MD5}not base64 !!"))

    def test_malformed_ssha(self):
        self.assertIsNone(to_credential("{SSHA}" + "QUJD"))        # 3 bytes
        self.assertIsNone(to_credential("{SSHA}uJDd0BIdJ9Z7yDCZNWdgYeb33+c="))   # digest only, no salt
        self.assertIsNone(to_credential("{SSHA}%%%%"))


class ParseLdif(unittest.TestCase):
    def test_parse_ldif(self):
        with open(FIXTURE) as f:
            self.assertEqual(parse_ldif(f.read()), [
                ("alice", MD5), ("bob", SSHA), ("carol", None), ("dave", MD5)])

    def test_comments_version_crlf_and_case(self):
        text = ("version: 1\r\n\r\n# a comment\r\ndn: uid=a,dc=x\r\nUID: alice\r\n"
                "# another\r\nuserpassword: {MD5}abc\r\n\r\n")
        self.assertEqual(parse_ldif(text), [("alice", "{MD5}abc")])

    def test_entry_without_uid_is_skipped(self):
        text = "dn: ou=people,dc=x\nobjectClass: organizationalUnit\n\ndn: uid=a,dc=x\nuid: a\n"
        self.assertEqual(parse_ldif(text), [("a", None)])

    def test_several_values_is_marked(self):
        text = "dn: uid=a,dc=x\nuid: a\nuserPassword: {MD5}abc\nuserPassword: {MD5}def\n"
        [(name, pw)] = parse_ldif(text)
        self.assertEqual(name, "a")
        self.assertEqual(scheme_of(pw), "(several values)")
        self.assertIsNone(to_credential(pw))

    def test_other_uid_attribute(self):
        text = "dn: cn=a,dc=x\ncn: alice\nuid: nope\nuserPassword: x\n"
        self.assertEqual(parse_ldif(text, uid_attr="cn"), [("alice", "x")])


class FakeSession:
    """Answers process_user's admin-API calls for the users in `users` (name -> representation)."""

    def __init__(self, users, fail_after=None):
        self.users = users
        self.lookups = 0
        self.fail_after = fail_after
        self.loaded = []

    def request(self, method, path, body=None, ok=(200, 201, 204)):
        if "/users?username=" in path:
            self.lookups += 1
            if self.fail_after is not None and self.lookups > self.fail_after:
                raise urllib.error.URLError(ConnectionResetError(104, "Connection reset by peer"))
            name = path.split("username=")[1].split("&")[0]
            return 200, [self.users[name]] if name in self.users else []
        if path.endswith("/credentials"):
            return 200, []
        self.loaded.append(path)
        return 204, None


class LinkedUsers(unittest.TestCase):
    LINKED = {"id": "1", "username": "lin", "federationLink": "ldap-provider-id"}

    def test_a_linked_user_is_not_loaded_by_default(self):
        for apply in (False, True):
            s = FakeSession({"lin": self.LINKED})
            self.assertEqual(process_user(s, "r", "lin", MD5, apply), "linked")
            self.assertEqual(s.loaded, [])

    def test_allow_linked_loads_it(self):
        s = FakeSession({"lin": self.LINKED})
        self.assertEqual(process_user(s, "r", "lin", MD5, False, allow_linked=True), "would-load")
        self.assertEqual(process_user(s, "r", "lin", MD5, True, allow_linked=True), "loaded")
        self.assertEqual(len(s.loaded), 1)

    def test_an_empty_federation_link_is_not_linked(self):
        s = FakeSession({"u": {"id": "2", "username": "u", "federationLink": ""}})
        self.assertEqual(process_user(s, "r", "u", MD5, False), "would-load")


class ConnectionLostPartWay(unittest.TestCase):
    def test_the_summary_so_far_is_printed_before_exit_2(self):
        users = {n: {"id": n, "username": n} for n in ("alice", "bob", "dave")}
        fake = FakeSession(users, fail_after=2)
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            ldif = os.path.join(d, "u.ldif")
            with open(ldif, "w") as f:
                f.write("dn: uid=alice\nuid: alice\nuserPassword: %s\n\ndn: uid=bob\nuid: bob\n\n"
                        "dn: uid=dave\nuid: dave\nuserPassword: %s\n" % (MD5, MD5))
            with mock.patch.object(import_ldap_hashes, "Session", return_value=fake), \
                    mock.patch.dict(os.environ, {"KC_PW": "pw"}), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = import_ldap_hashes.main(["--ldif", ldif, "--url", "https://kc.test", "--realm", "r",
                                                  "--admin-user", "a", "--admin-pass-env", "KC_PW"])
        self.assertEqual(status, 2)
        self.assertIn("would-load 1", out.getvalue())
        self.assertIn("no-password 1", out.getvalue())
        self.assertIn("error: ", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())


DN = "uid=%s,ou=people,dc=example,dc=org"


class Keycloak:
    """A realm for the link tests: users by id, each perhaps linked to an LDAP entry.  Records every write."""

    def __init__(self, users, hash_providers=("x3-md5", "ldap-ssha")):
        self.users = {u["id"]: u for u in users}
        self.hash_providers = hash_providers
        self.writes = []
        self.passwords = set()   # ids that already have a password

    def request(self, method, path, body=None, ok=(200, 201, 204)):
        if method != "GET":
            self.writes.append((method, path, body))
            return 204, None
        if path.endswith("/admin/serverinfo"):
            return 200, {"providers": {"password-hashing": {"providers": {n: {} for n in self.hash_providers}}}}
        if "/users?q=" in path:
            wanted = urllib.parse.unquote(path.split("q=")[1].split("&")[0])
            name, _, value = wanted.partition(":")
            value = value.strip('"')
            return 200, [u for u in self.users.values() if value in (u.get("attributes") or {}).get(name, [])]
        if "/users?username=" in path:
            name = urllib.parse.unquote(path.split("username=")[1].split("&")[0])
            return 200, [u for u in self.users.values() if u["username"] == name]
        if path.endswith("/credentials"):
            uid = urllib.parse.unquote(path.split("/users/")[1].split("/")[0])
            return 200, [{"type": "password", "credentialData": "{}"}] if uid in self.passwords else []
        uid = urllib.parse.unquote(path.split("/users/")[1])
        if uid not in self.users:
            return 404, None
        return 200, dict(self.users[uid])


def linked(uid, name, dn=None):
    return {"id": uid, "username": name, "federationLink": "ldap-provider",
            "attributes": {"LDAP_ENTRY_DN": [dn or DN % name], "LDAP_ID": ["uuid-" + name]}}


def local(uid, name):
    return {"id": uid, "username": name}


class ParseEntries(unittest.TestCase):
    def test_each_entry_keeps_its_dn(self):
        text = "dn: uid=a,dc=x\nuid: a\nuserPassword: %s\n\ndn:: %s\nuid: b\n" % (
            MD5, base64.b64encode("uid=b,ou=été,dc=x".encode()).decode())
        self.assertEqual(import_ldap_hashes.parse_entries(text),
                         [("uid=a,dc=x", "a", MD5), ("uid=b,ou=été,dc=x", "b", None)])

    def test_a_value_that_is_not_base64_is_not_dropped_silently(self):
        # one bad and one good value used to count as one value and load; now the entry is not loadable
        text = "dn: uid=a,dc=x\nuid: a\nuserPassword:: !!!notbase64\nuserPassword: %s\n" % MD5
        [(_, _, pw)] = import_ldap_hashes.parse_entries(text)
        self.assertIs(pw, SEVERAL)
        text = "dn: uid=a,dc=x\nuid: a\nuserPassword:: !!!notbase64\n"
        [(_, _, pw)] = import_ldap_hashes.parse_entries(text)
        self.assertEqual(import_ldap_hashes.classify(pw), "unsupported:(undecodable)")


class RecordLinks(unittest.TestCase):
    """Before the unlink: which Keycloak user is each LDAP entry linked to."""

    def record(self, kc, entries):
        return import_ldap_hashes.record_links(kc, "r", entries)

    def test_a_linked_user_is_recorded_by_its_entrys_dn(self):
        kc = Keycloak([linked("id-a", "alice")])
        links, counts = self.record(kc, [(DN % "alice", "alice", MD5)])
        self.assertEqual(links, {import_ldap_hashes.normalise_dn(DN % "alice"): {"id": "id-a", "username": "alice"}})
        self.assertEqual(counts, {"recorded": 1})
        self.assertEqual(kc.writes, [])

    def test_a_local_account_of_the_same_name_is_not_this_entry(self):
        # LDAP has uid=foo, Keycloak has a local foo that never came from the directory
        kc = Keycloak([local("id-f", "foo")])
        links, counts = self.record(kc, [(DN % "foo", "foo", MD5)])
        self.assertEqual(links, {})
        self.assertEqual(counts, {"not-linked-to-this-entry": 1})

    def test_the_same_uid_in_another_ou_is_not_this_entry(self):
        kc = Keycloak([linked("id-a", "alice", dn="uid=alice,ou=staff,dc=example,dc=org")])
        links, counts = self.record(kc, [("uid=alice,ou=guests,dc=example,dc=org", "alice", MD5),
                                         ("uid=alice,ou=staff,dc=example,dc=org", "alice", MD5)])
        self.assertEqual(list(links.values()), [{"id": "id-a", "username": "alice"}])
        self.assertEqual(counts, {"not-linked-to-this-entry": 1, "recorded": 1})

    def test_dn_comparison_ignores_case_and_spaces_around_commas(self):
        kc = Keycloak([linked("id-a", "alice", dn="UID=alice, OU=People,DC=example,DC=org")])
        links, _ = self.record(kc, [(DN % "alice", "alice", MD5)])
        self.assertEqual(len(links), 1)

    def test_an_entry_with_no_keycloak_user_is_no_such_user(self):
        links, counts = self.record(Keycloak([]), [(DN % "ghost", "ghost", MD5)])
        self.assertEqual((links, counts), ({}, {"no-such-user": 1}))

    def test_the_same_dn_twice_is_refused(self):
        kc = Keycloak([linked("id-a", "alice")])
        with self.assertRaises(ValueError) as raised:
            self.record(kc, [(DN % "alice", "alice", MD5), (DN % "alice", "alice", SSHA)])
        self.assertIn("twice", str(raised.exception))


class LoadByRecordedLink(unittest.TestCase):
    """After the unlink: an entry is loaded onto the user recorded for it, found by id."""

    LINKS = {import_ldap_hashes.normalise_dn(DN % "alice"): {"id": "id-a", "username": "alice"}}

    def load(self, kc, dn, pw, apply, **kw):
        return import_ldap_hashes.process_recorded(kc, "r", dn, pw, self.LINKS, apply, **kw)

    def test_the_recorded_user_is_loaded_and_only_the_credential_is_sent(self):
        kc = Keycloak([local("id-a", "alice")])   # unlinked by now
        self.assertEqual(self.load(kc, DN % "alice", MD5, False), "would-load")
        self.assertEqual(kc.writes, [])
        self.assertEqual(self.load(kc, DN % "alice", MD5, True), "loaded")
        [(method, path, body)] = kc.writes
        self.assertEqual((method, path), ("PUT", "/admin/realms/r/users/id-a"))
        self.assertEqual(list(body), ["credentials"])   # nothing else of the user is written back

    def test_an_entry_that_was_not_recorded_is_not_loaded_even_if_a_user_has_its_name(self):
        kc = Keycloak([local("id-a", "alice"), local("id-f", "foo")])
        self.assertEqual(self.load(kc, DN % "foo", MD5, True), "not-recorded")
        self.assertEqual(kc.writes, [])

    def test_a_recorded_user_that_is_gone_is_no_such_user(self):
        self.assertEqual(self.load(Keycloak([]), DN % "alice", MD5, True), "no-such-user")

    def test_a_user_that_is_still_linked_is_left_alone(self):
        kc = Keycloak([linked("id-a", "alice")])
        self.assertEqual(self.load(kc, DN % "alice", MD5, True), "linked")
        self.assertEqual(self.load(kc, DN % "alice", MD5, True, allow_linked=True), "loaded")

    def test_a_user_with_a_password_is_left_alone(self):
        kc = Keycloak([local("id-a", "alice")])
        kc.passwords.add("id-a")
        self.assertEqual(self.load(kc, DN % "alice", MD5, True), "already-has-password")
        self.assertEqual(kc.writes, [])


class ByUsername(unittest.TestCase):
    def test_only_the_credential_is_sent_and_the_id_is_escaped(self):
        kc = Keycloak([local("f:prov:alice", "alice")])   # an id as a non-imported federated user has it
        self.assertEqual(process_user(kc, "r", "alice", MD5, True), "linked")
        self.assertEqual(kc.writes, [])
        self.assertEqual(process_user(kc, "r", "alice", MD5, True, allow_linked=True), "loaded")
        [(_, path, body)] = kc.writes
        self.assertEqual(path, "/admin/realms/r/users/f%3Aprov%3Aalice")
        self.assertEqual(list(body), ["credentials"])


class Main(unittest.TestCase):
    def run_main(self, kc, ldif_text, *args):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            ldif = os.path.join(d, "u.ldif")
            with open(ldif, "w") as f:
                f.write(ldif_text)
            args = [a.replace("{dir}", d) for a in args]
            with mock.patch.object(import_ldap_hashes, "Session", return_value=kc), \
                    mock.patch.dict(os.environ, {"KC_PW": "pw"}), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = import_ldap_hashes.main(["--ldif", ldif, "--url", "https://kc.test", "--realm", "r",
                                                  "--admin-user", "a", "--admin-pass-env", "KC_PW"] + args)
            files = {n: open(os.path.join(d, n)).read() for n in os.listdir(d) if n != "u.ldif"}
        return status, out.getvalue(), err.getvalue(), files

    LDIF = "dn: %s\nuid: alice\nuserPassword: %s\n" % (DN % "alice", MD5)

    def test_apply_needs_the_recorded_links_or_an_explicit_choice_of_user_names(self):
        kc = Keycloak([local("id-a", "alice")])
        status, _, err, _ = self.run_main(kc, self.LDIF, "--apply")
        self.assertEqual(status, 2)
        self.assertIn("--links", err)
        self.assertIn("--match-by-username", err)
        self.assertEqual(kc.writes, [])

    def test_record_then_load(self):
        kc = Keycloak([linked("id-a", "alice"), local("id-f", "foo")])
        ldif = self.LDIF + "\ndn: %s\nuid: foo\nuserPassword: %s\n" % (DN % "foo", MD5)
        status, out, _, files = self.run_main(kc, ldif, "--record-links", "{dir}/links.json")
        self.assertEqual(status, 0)
        self.assertIn("recorded 1", out)
        self.assertIn("not-linked-to-this-entry 1", out)
        self.assertEqual(kc.writes, [])
        self.assertNotIn(MD5, files["links.json"])   # the file holds no hash
        kc.users["id-a"] = local("id-a", "alice")    # the unlink
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "links.json")
            with open(path, "w") as f:
                f.write(files["links.json"])
            status, out, _, _ = self.run_main(kc, ldif, "--links", path, "--apply")
        self.assertEqual(status, 0)
        self.assertIn("loaded 1", out)
        self.assertIn("not-recorded 1", out)
        self.assertEqual([path for _, path, _ in kc.writes], ["/admin/realms/r/users/id-a"])

    def test_apply_is_refused_when_keycloak_has_not_loaded_the_hash_providers(self):
        kc = Keycloak([local("id-a", "alice")], hash_providers=("pbkdf2-sha512",))
        status, _, err, _ = self.run_main(kc, self.LDIF, "--apply", "--match-by-username")
        self.assertEqual(status, 2)
        self.assertIn("x3-md5", err)
        self.assertEqual(kc.writes, [])

    def test_by_user_name_still_works_when_asked_for(self):
        kc = Keycloak([local("id-a", "alice")])
        status, out, _, _ = self.run_main(kc, self.LDIF, "--apply", "--match-by-username")
        self.assertEqual(status, 0)
        self.assertIn("loaded 1", out)


class PlainHttpAndLogin(unittest.TestCase):
    def run_main(self, session, url, *extra):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            ldif = os.path.join(d, "u.ldif")
            with open(ldif, "w") as f:
                f.write("dn: uid=alice\nuid: alice\nuserPassword: %s\n\ndn: uid=bob\nuid: bob\nuserPassword: %s\n" % (MD5, MD5))
            with mock.patch.object(import_ldap_hashes, "Session", return_value=session) as made, \
                    mock.patch.dict(os.environ, {"KC_PW": "pw"}), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = import_ldap_hashes.main(["--ldif", ldif, "--url", url, "--realm", "r",
                                                  "--admin-user", "a", "--admin-pass-env", "KC_PW"] + list(extra))
        return status, out.getvalue(), err.getvalue(), made.called

    def test_plain_http_to_another_host_is_refused_before_the_password_is_sent(self):
        status, _, err, logged_in = self.run_main(Keycloak([]), "http://kc.example.org")
        self.assertEqual(status, 2)
        self.assertIn("in clear", err)
        self.assertFalse(logged_in)

    def test_plain_http_to_this_machine_and_on_request_is_allowed(self):
        for url, extra in (("http://localhost:8080", ()), ("http://127.0.0.1:8080", ()), ("http://[::1]:8080", ()),
                           ("http://kc.example.org", ("--allow-http",))):
            status, _, err, logged_in = self.run_main(Keycloak([]), url, *extra)
            self.assertEqual((status, logged_in), (0, True), (url, err))

    def test_a_login_that_fails_part_way_stops_the_run_with_exit_2(self):
        class Expiring(Keycloak):
            def request(self, method, path, body=None, ok=(200, 201, 204)):
                if "username=bob" in path:
                    raise import_ldap_hashes.LoginFailed("admin login failed: HTTP 401")
                return super().request(method, path, body, ok)
        status, out, err, _ = self.run_main(Expiring([local("id-a", "alice"), local("id-b", "bob")]), "https://kc.test")
        self.assertEqual(status, 2)
        self.assertIn("admin login failed", err)
        self.assertNotIn("failed 1", out)   # not counted as that user's failure
        self.assertIn("would-load 1", out)


if __name__ == "__main__":
    unittest.main()
