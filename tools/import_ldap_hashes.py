#!/usr/bin/env python3
"""Load the password hashes of an LDAP directory (an LDIF export) into Keycloak.  Standard library only.

    import_ldap_hashes.py --ldif FILE --url U --realm R --admin-user A --admin-pass-env VAR --record-links LINKS
    import_ldap_hashes.py --ldif FILE --url U --realm R --admin-user A --admin-pass-env VAR --links LINKS [--apply]
    options: [--uid-attr uid] [--match-by-username] [--allow-linked] [--allow-http]

Loads, for each entry of the LDIF file whose `userPassword` is a {MD5} or {SSHA} hash, that hash onto the
Keycloak user the entry belongs to, when the user has no password yet, through the admin API in the form
the shim jar's `x3-md5` and `ldap-ssha` hash providers verify; the user logs in with the original
password, and Keycloak re-hashes it to the realm's policy at that first login.

Which user an entry belongs to is decided before the users are unlinked from the LDAP provider, not
by name afterwards: a name cannot tell a former LDAP user from another account of that name, and the
directory's password would be loaded onto that other account.  While a user is linked, Keycloak
keeps the entry's DN on it (LDAP_ENTRY_DN); "Unlink users" removes that but keeps the user's id.  So:

1. While the users are still linked, run with --record-links LINKS.  It writes which Keycloak user
   each entry is linked to (DN, user id, user name; no hashes) and changes nothing in Keycloak.
2. Unlink the users and remove the provider.
3. Run with --links LINKS: without --apply it only reports what it would do, with --apply it loads.
   An entry that was not recorded is `not-recorded` and is never loaded.

--match-by-username matches by user name instead, for a realm where no such clash can exist.
--apply needs one of the two.

A user still linked to a user-storage provider is not loaded (outcome `linked`) unless --allow-linked
is given.  Loading a linked user freezes their password: Keycloak asks the directory only for a user
with no local password, so from then on a password changed in the directory is refused and the old one
still logs in; a password reset through Keycloak answers 204, yet the new password is refused and the
old one still logs in; a later run reports `already-has-password`, so it cannot refresh the hash; and
the user's SCRAM verifier is not served until their next password login.

Before it loads anything, --apply checks that Keycloak has the hash providers the entries need.  Only
the credential is written to a user.  A plain http:// URL is refused unless it points at this machine
(--allow-http overrides that), and redirects are never followed.

Prints one line per outcome with its count:
  recorded                              --record-links: the entry's user was written to LINKS
  not-linked-to-this-entry              --record-links: a user of that name exists but is not linked
                                        to this directory entry
  not-recorded                          --links: the entry is not in LINKS; never loaded
  loaded (would-load without --apply)   the hash was loaded
  linked                                the user is still linked to a user-storage provider (LDAP);
                                        not loaded (see --allow-linked)
  already-has-password                  the user has a password credential; left alone
  no-such-user                          no Keycloak user of that name
  no-password                           the entry has no userPassword
  unsupported:<scheme>                  another scheme, no scheme, a malformed {MD5}/{SSHA} value
                                        (unsupported:{MD5}(malformed)), or several values
                                        (unsupported:(several values))
  failed                                the admin API refused this user; the reason is printed on
                                        standard error, by user name, and the run goes on

Exit status: 0 when no user failed; 1 when at least one user failed; 2 on a usage error or when the
admin login or the connection fails (the counts of what was done until then are printed first).
The admin token is renewed during the run, so a large file is not cut off by the token's lifespan.
A hash is never printed, and the admin password is read from the environment variable named by
--admin-pass-env.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys
import urllib.parse
from typing import Optional

from kc_admin import LoginFailed, Session, plain_http_problem

NO_SCHEME = "(no scheme prefix)"
LABEL = "ldap-import"
_SCHEME = re.compile(r"^\{[^}]*\}")
_SHA1_LEN = 20


class _Several(str):
    """The password of an entry with several userPassword values: never a hash, never guessed at."""


SEVERAL = _Several("(several values)")


class _Undecodable(str):
    """A userPassword value given as base64 that is not base64: not a hash, and not to be skipped silently."""


UNDECODABLE = _Undecodable("(undecodable)")
LINK_ATTRIBUTE = "LDAP_ENTRY_DN"   # what Keycloak keeps on a linked user, and drops at "Unlink users"
HASH_SPI = "password-hashing"


def _unfold(text: str) -> list:
    lines = []
    for line in re.split(r"\r\n|\n|\r", text.lstrip("﻿")):
        if line.startswith(" ") and lines:
            lines[-1] += line[1:]
        else:
            lines.append(line)
    return lines


def parse_entries(text: str, uid_attr: str = "uid") -> list:
    """[(dn or None, username, decoded userPassword or None)] of the entries that have `uid_attr`, in file order.

    Handles `name: value` and base64 `name:: value`, folded lines, comments, CRLF and a version line;
    attribute names are case-insensitive.  An entry with several userPassword values gets SEVERAL, and a
    base64 value that does not decode counts as a value (UNDECODABLE when it is the only one).
    """
    uid_attr = uid_attr.lower()
    out = []
    entries = [[]]
    for line in _unfold(text):
        if line.startswith("#"):
            continue
        if line.strip() == "":
            entries.append([])
        else:
            entries[-1].append(line)
    for lines in entries:
        dn, uids, passwords = None, [], []
        for line in lines:
            name, sep, rest = line.partition(":")
            if not sep:
                continue
            name = name.split(";", 1)[0].strip().lower()
            if name not in (uid_attr, "userpassword", "dn"):
                continue
            if rest.startswith(":"):
                try:
                    raw = base64.b64decode(rest[1:].strip(), validate=True)
                except (binascii.Error, ValueError):
                    if name == "userpassword":
                        passwords.append(UNDECODABLE)
                    continue
                try:
                    value = raw.decode("utf-8")
                except UnicodeDecodeError:
                    value = raw.decode("latin-1")
            elif rest.startswith("<"):
                continue    # a URL value: not something to load
            else:
                value = rest.lstrip(" ")
            if name == "dn":
                dn = value
            else:
                (uids if name == uid_attr else passwords).append(value)
        if not uids:
            continue
        out.append((dn, uids[0], SEVERAL if len(passwords) > 1 else (passwords[0] if passwords else None)))
    return out


def parse_ldif(text: str, uid_attr: str = "uid") -> list:
    """[(username, decoded userPassword or None)]: parse_entries without the DNs."""
    return [(name, password) for _, name, password in parse_entries(text, uid_attr)]


def normalise_dn(dn: str) -> str:
    """A DN as a key: lower case, no spaces around the commas and the first `=` of each part."""
    parts = []
    for part in re.split(r"(?<!\\),", dn):
        name, sep, value = part.partition("=")
        parts.append(name.strip() + sep + value.strip())
    return ",".join(parts).lower()


def scheme_of(user_password: str) -> str:
    """"{MD5}", "{SSHA}" (any case), another {...} verbatim, "(several values)", or "(no scheme prefix)"."""
    if isinstance(user_password, (_Several, _Undecodable)):
        return str(user_password)
    m = _SCHEME.match(user_password)
    if not m:
        return NO_SCHEME
    s = m.group(0)
    return s.upper() if s.upper() in ("{MD5}", "{SSHA}") else s


def _b64(s: str) -> Optional[bytes]:
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def to_credential(user_password: str) -> Optional[dict]:
    """The admin-API credential of a well-formed {MD5} or {SSHA} value, else None."""
    scheme = scheme_of(user_password)
    if scheme not in ("{MD5}", "{SSHA}"):
        return None
    body = user_password[len(scheme):]
    raw = _b64(body)
    if scheme == "{MD5}":
        if raw is None or len(raw) != 16:
            return None
        algorithm, secret = "x3-md5", {"value": body, "salt": ""}
    else:
        if raw is None or len(raw) <= _SHA1_LEN:
            return None
        algorithm = "ldap-ssha"
        secret = {"value": base64.b64encode(raw[:_SHA1_LEN]).decode(),
                  "salt": base64.b64encode(raw[_SHA1_LEN:]).decode()}
    return {"type": "password", "userLabel": LABEL,
            "credentialData": json.dumps({"hashIterations": 1, "algorithm": algorithm}),
            "secretData": json.dumps(secret)}


def classify(user_password: Optional[str]) -> Optional[str]:
    """The outcome that needs no Keycloak lookup (no-password, unsupported:...), None when loadable."""
    if user_password is None:
        return "no-password"
    if isinstance(user_password, _Undecodable):
        return "unsupported:" + str(user_password)
    if to_credential(user_password) is None:
        scheme = scheme_of(user_password)
        return "unsupported:" + scheme + ("(malformed)" if scheme in ("{MD5}", "{SSHA}") else "")
    return None


def _load(session, r, user, user_password, apply, allow_linked):
    """The outcome for a Keycloak user that has been matched to an entry; loads the hash when `apply`.

    Only the credential is sent: writing the whole user back would revert anything changed since it
    was read, and put the user's attributes into the admin event.
    """
    early = classify(user_password)
    if early:
        return early
    # A user Keycloak did not import has no federationLink; its id says where it lives ("f:<provider>:...").
    if (user.get("federationLink") or str(user["id"]).startswith("f:")) and not allow_linked:
        return "linked"
    uid = urllib.parse.quote(str(user["id"]), safe="")
    _, creds = session.request("GET", "/admin/realms/%s/users/%s/credentials" % (r, uid))
    if any(c.get("type") == "password" and c.get("credentialData") for c in creds):
        return "already-has-password"
    if not apply:
        return "would-load"
    session.request("PUT", "/admin/realms/%s/users/%s" % (r, uid), {"credentials": [to_credential(user_password)]})
    return "loaded"


def process_user(session, realm, name, user_password, apply, allow_linked=False):
    """The outcome for one LDIF entry, matched by user name; loads the hash when `apply`.

    Matching by name cannot tell a former LDAP user from another account of that name: use it only
    for a realm where that cannot happen.  A user linked to a user-storage provider is `linked` and
    left alone unless `allow_linked`.  Raises RuntimeError on an API refusal.
    """
    r = urllib.parse.quote(realm, safe="")
    _, users = session.request("GET", "/admin/realms/%s/users?username=%s&exact=true"
                               % (r, urllib.parse.quote(name, safe="")))
    user = next((u for u in users if u.get("username", "").lower() == name.lower()), None)
    if user is None:
        return "no-such-user"
    return _load(session, r, user, user_password, apply, allow_linked)


def _linked_to(user, dn):
    """Whether this Keycloak user is linked to the LDAP entry `dn`."""
    values = (user.get("attributes") or {}).get(LINK_ATTRIBUTE) or []
    return bool(user.get("federationLink")) and any(normalise_dn(v) == normalise_dn(dn) for v in values)


def record_links(session, realm, entries):
    """({normalised DN: {"id", "username"}}, counts): the Keycloak user each LDAP entry is linked to.

    For use while the users are still linked: Keycloak keeps the entry's DN on a linked user
    (LDAP_ENTRY_DN) and drops it at "Unlink users", while the user's id survives.  Reads only.
    An entry is `recorded`, `no-such-user`, `not-linked-to-this-entry` (a user of that name exists but
    is not linked to this entry: a local account, or the same uid in another part of the directory)
    or `no-dn`.  The same DN twice, or two entries linked to one user, raises ValueError.
    """
    r = urllib.parse.quote(realm, safe="")
    links, counts, seen = {}, {}, set()
    for dn, name, _ in entries:
        if dn is None:
            counts["no-dn"] = counts.get("no-dn", 0) + 1
            continue
        key = normalise_dn(dn)
        if key in seen:
            raise ValueError("the LDIF file has the entry %s twice" % dn)
        seen.add(key)
        _, by_name = session.request("GET", "/admin/realms/%s/users?username=%s&exact=true"
                                     % (r, urllib.parse.quote(name, safe="")))
        user = next((u for u in by_name if _linked_to(u, dn)), None)
        if user is None:   # the user name may differ from the uid: ask for the entry itself
            _, by_dn = session.request("GET", "/admin/realms/%s/users?q=%s"
                                       % (r, urllib.parse.quote('%s:"%s"' % (LINK_ATTRIBUTE, dn), safe="")))
            user = next((u for u in by_dn if _linked_to(u, dn)), None)
        if user is None:
            outcome = "not-linked-to-this-entry" if by_name else "no-such-user"
        else:
            other = next((k for k, v in links.items() if v["id"] == user["id"]), None)
            if other is not None:
                raise ValueError("the entries %s and %s are both linked to the user %s" % (other, key, user.get("username")))
            links[key] = {"id": user["id"], "username": user.get("username")}
            outcome = "recorded"
        counts[outcome] = counts.get(outcome, 0) + 1
    return links, counts


def process_recorded(session, realm, dn, user_password, links, apply, allow_linked=False):
    """The outcome for one LDIF entry, matched by the link recorded before the unlink; loads when `apply`.

    An entry that was not recorded is `not-recorded` and is never loaded, whatever users exist by its name.
    """
    record = links.get(normalise_dn(dn)) if dn is not None else None
    if record is None:
        return "not-recorded"
    r = urllib.parse.quote(realm, safe="")
    status, user = session.request("GET", "/admin/realms/%s/users/%s"
                                   % (r, urllib.parse.quote(str(record["id"]), safe="")), ok=(200, 404))
    if status == 404 or not user:
        return "no-such-user"
    return _load(session, r, user, user_password, apply, allow_linked)


def check_hash_providers(session, entries):
    """Raise RuntimeError unless Keycloak has loaded the hash providers the loadable entries need.

    Without them the load still succeeds, the users cannot log in, and a second run skips them as
    already-has-password.
    """
    needed = set()
    for _, _, user_password in entries:
        if user_password is not None and classify(user_password) is None:
            needed.add(json.loads(to_credential(user_password)["credentialData"])["algorithm"])
    _, info = session.request("GET", "/admin/serverinfo")
    loaded = (((info or {}).get("providers") or {}).get(HASH_SPI) or {}).get("providers") or {}
    missing = sorted(needed - set(loaded))
    if missing:
        raise RuntimeError("Keycloak has not loaded the password hash provider%s %s: install the shim jar "
                           "(keycloak-irc-shim) in providers/, run kc.sh build and restart Keycloak, then run "
                           "this again; nothing was loaded" % ("s" if len(missing) > 1 else "", ", ".join(missing)))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ldif", required=True, help="LDIF export of the directory")
    p.add_argument("--url", required=True)
    p.add_argument("--realm", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-pass-env", required=True, help="name of the environment variable holding the admin password")
    p.add_argument("--uid-attr", default="uid", help="the LDIF attribute holding the user name (default uid)")
    p.add_argument("--record-links", metavar="FILE",
                   help="while the users are still linked: write which Keycloak user each LDAP entry is linked to, "
                        "and stop; changes nothing in Keycloak")
    p.add_argument("--links", metavar="FILE",
                   help="the file --record-links wrote: load each entry onto the user recorded for it")
    p.add_argument("--match-by-username", action="store_true",
                   help="match entries to users by name instead of by recorded link; a name cannot tell a former "
                        "LDAP user from another account of that name")
    p.add_argument("--apply", action="store_true", help="load the hashes (without it nothing is changed)")
    p.add_argument("--allow-linked", action="store_true",
                   help="also load users still linked to a user-storage provider (LDAP); this freezes their "
                        "password: changes made in the directory or through Keycloak no longer take effect, "
                        "and a later run cannot refresh the hash")
    p.add_argument("--allow-http", action="store_true",
                   help="send the admin password over plain http to a host that is not this machine")
    a = p.parse_args(argv)
    if a.record_links and (a.apply or a.links or a.match_by_username):
        print("error: --record-links only records; it does not go with --apply, --links or --match-by-username",
              file=sys.stderr)
        return 2
    if a.links and a.match_by_username:
        print("error: --links and --match-by-username are two ways to match; give one", file=sys.stderr)
        return 2
    if a.apply and not (a.links or a.match_by_username):
        print("error: --apply needs --links FILE (written by --record-links before the users were unlinked), "
              "or --match-by-username to match by user name", file=sys.stderr)
        return 2
    problem = None if a.allow_http else plain_http_problem(a.url)
    if problem:
        print("error: %s" % problem, file=sys.stderr)
        return 2
    password = os.environ.get(a.admin_pass_env)
    if password is None:
        print("environment variable %s is not set" % a.admin_pass_env, file=sys.stderr)
        return 2
    try:
        with open(a.ldif, encoding="utf-8") as f:
            entries = parse_entries(f.read(), a.uid_attr)
    except (OSError, UnicodeDecodeError) as e:
        print("error: cannot read %s: %s" % (a.ldif, e.__class__.__name__), file=sys.stderr)
        return 2
    links = None
    if a.links:
        try:
            with open(a.links, encoding="utf-8") as f:
                recorded = json.load(f)
            links = recorded["links"]
            if recorded.get("realm") != a.realm:
                raise ValueError("it was recorded for realm %r" % recorded.get("realm"))
        except (OSError, ValueError, KeyError, TypeError) as e:
            print("error: cannot use %s: %s" % (a.links, e), file=sys.stderr)
            return 2
    counts = {}
    done = "recorded" if a.record_links else "loaded" if a.apply else "would-load"

    def summary():
        counts.setdefault(done, 0)
        for outcome in sorted(counts):
            print("%s %d" % (outcome, counts[outcome]))

    try:
        session = Session(a.url, a.admin_user, password)
        if a.record_links:
            links, counts = record_links(session, a.realm, entries)
            with open(a.record_links, "w", encoding="utf-8") as f:
                json.dump({"realm": a.realm, "links": links}, f, indent=1, sort_keys=True)
                f.write("\n")
            summary()
            return 0
        if a.apply:
            check_hash_providers(session, entries)
        for dn, name, user_password in entries:
            try:
                if links is not None:
                    outcome = process_recorded(session, a.realm, dn, user_password, links, a.apply, a.allow_linked)
                else:
                    outcome = process_user(session, a.realm, name, user_password, a.apply, a.allow_linked)
            except LoginFailed:
                raise   # the run cannot go on: not this user's failure
            except (RuntimeError, ValueError, KeyError) as e:
                print("error: user %s: %s" % (name, e), file=sys.stderr)
                outcome = "failed"
            counts[outcome] = counts.get(outcome, 0) + 1
    except (RuntimeError, OSError, ValueError) as e:   # the admin login, the connection (URLError is an OSError), a refusal
        print("error: %s" % (e,), file=sys.stderr)
        if counts:
            print("stopped after %d of %d entries; counts so far:" % (sum(counts.values()), len(entries)))
            summary()
        return 2
    summary()
    return 1 if counts.get("failed") else 0


if __name__ == "__main__":
    sys.exit(main())
