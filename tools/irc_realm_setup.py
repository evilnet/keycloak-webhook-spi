#!/usr/bin/env python3
"""Idempotent set-up of a Keycloak realm for the IRC credentials SPI.  Standard library only.

    irc_realm_setup.py --url U --realm R --admin-user A --admin-pass-env VAR [--service-client CLIENT]
                       [--drop-legacy-scram-attributes]
    irc_realm_setup.py --url U --realm R --admin-user A --admin-pass-env VAR --show-flows

Creates the realm roles `irc-read-credentials` (GET /realms/R/irc/credentials/{username}) and
`irc-manage-certfp` (/realms/R/irc/certfp/{username}) and, with --service-client, grants both to
that client's service account.

Copies the realm's bound direct-grant and browser flows (whatever they are: the built-in ones
or custom ones) to `irc direct grant` and `irc browser`, puts the IRC steps in each as REQUIRED,
and binds both copies to the realm:

- `irc direct grant`: `irc-account-state`, then `irc-credential-sync`, as the last two top-level
  executions, after every other step of the flow (the conditional OTP sub-flow included), so they
  run only once every factor the flow demands is satisfied;
- `irc browser`: `irc-credential-sync` directly after the username/password form, in the same
  (sub-)flow, since only that form's request carries the password.

A copy an earlier version set up is brought to this layout.  If a bound flow has no password
step, it exits 1 before changing anything.  So it does when a step cannot go in without changing
what the flow's other steps do: the IRC steps are REQUIRED, and Keycloak runs the ALTERNATIVE
steps of a level only when that level has no REQUIRED one, so a password step that is one of
several alternatives (next to a passwordless login, say) is refused.

With --show-flows the tool only prints: the flows the realm binds for browser and direct-grant
logins and the flow of every client that overrides one, each as a tree of its steps with their
requirements, and whether the IRC steps can be placed in it.  It reads only, needs neither jar,
and never prints a step's configuration.  Run it first on a realm whose flows were customised.
A client that overrides a flow does not use the realm's: the tool does not set such a flow up.

Before anything else it checks that Keycloak has both jars' providers loaded (the shim jar's
password policy and login steps, the webhook jar's hooks behind them and its credential types),
and exits 1 naming the missing ones if not: without the shim jar the flow steps cannot be added,
and without the webhook jar they would do nothing.

A run that stopped part-way (a lost connection, a refusal) can simply be run again.  A flow named
as a copy that the realm does not bind yet is taken over when it is a copy of the bound flow (the
same steps, with or without IRC steps): its IRC steps are put in place and it is bound.  A flow of
that name with other steps is somebody else's: the tool exits 1 before changing anything.

Registers and enables the required action `irc-ecdsa-enroll` (not a default action), with which
a user adds an ECDSA key from the account page.

Declares the user attribute `x509_fingerprints` in the realm's User Profile (multivalued, seen by
the user and admins, edited by nobody: only the irc-certfp credentials write it); it is the index
those credentials keep, and the ircd searches it for a certificate login.  A declaration an earlier
version made (edit for admins) is corrected.  Adds the event listener `irc-certfp-mirror` to the
realm's event listeners, keeping the others; it keeps the attribute right when a certificate is
removed on the account page or through the admin API.

With --drop-legacy-scram-attributes, also removes the SCRAM verifier user attributes of earlier
versions (scram_sha256_*, x3_scram_*) from every user and prints how many users it changed.  A user
the admin API refuses is reported on standard error by name and counted as failed; the run goes on.

The admin token is renewed during the run (before it expires, or when a request answers 401), so a
long run is not cut off by the master realm's short token lifespan.  A plain http:// URL is refused
unless it points at this machine (--allow-http overrides that), and redirects are never followed.

Exit status: 0 when everything is in place; 1 on any error (a refusal by the admin API, a flow
without a password step, a jar's providers not loaded, a flow of a copy's name that is not a
copy, a user --drop-legacy-scram-attributes could not change, a failed admin
login, Keycloak unreachable or answering something that is not JSON), reported as one line on
standard error; 2 when the admin password's environment variable is not set or the URL is refused.
"""
import argparse
import os
import sys
import urllib.parse

from kc_admin import Session, plain_http_problem

# (name, description) of each realm role the tool creates and grants to --service-client.
ROLES = (
    ("irc-read-credentials", "Read IRC credentials and account state (irc SPI endpoint)"),
    ("irc-manage-certfp", "Add, list and remove users' IRC certificates (irc SPI endpoint)"),
)

SYNC_STEP = "irc-credential-sync"
ACCOUNT_STATE_STEP = "irc-account-state"
# Where a copy's IRC steps go: the last top-level executions, or directly after the password step.
LAST = "last"
AFTER_PASSWORD = "after-password"
# (the copy, the realm's binding it replaces, the password step it must contain, placement, the steps in order)
FLOW_COPIES = (
    ("irc direct grant", "directGrantFlow", "direct-grant-validate-password", LAST, (ACCOUNT_STATE_STEP, SYNC_STEP)),
    ("irc browser", "browserFlow", "auth-username-password-form", AFTER_PASSWORD, (SYNC_STEP,)),
)

ECDSA_ENROLL = "irc-ecdsa-enroll"
ECDSA_ENROLL_NAME = "IRC: add an ECDSA key"

CERTFP_ATTRIBUTE = "x509_fingerprints"
CERTFP_DISPLAY_NAME = "IRC certificate fingerprints (SHA-256)"
CERTFP_VIEW = ("admin", "user")
CERTFP_EDIT = ()   # nobody: an admin-API user update must not be able to erase or type the index
CERTFP_LISTENER = "irc-certfp-mirror"

# The providers the set-up relies on, by the SPI the server info lists them under.  The shim jar
# brings the names a realm's data carries (the password policy, the login steps); the webhook jar
# brings what they do (its hooks, listed under the shim's own SPIs) and everything else.
REQUIRED_PROVIDERS = (
    ("password-policy", "scramSha256"),
    ("authenticator", ACCOUNT_STATE_STEP),
    ("authenticator", SYNC_STEP),
    ("irc-scram-policy-hook", "module"),
    ("irc-login-step-hook", ACCOUNT_STATE_STEP),
    ("irc-login-step-hook", SYNC_STEP),
    ("required-action", ECDSA_ENROLL),
    ("eventsListener", CERTFP_LISTENER),
    ("credential", "irc-scram-sha256"),
    ("credential", "irc-ecdsa-pubkey"),
    ("credential", "irc-certfp"),
)
# SPIs whose provider ids repeat a name of another SPI: named with the SPI in a message.
_HOOK_SPIS = ("irc-scram-policy-hook", "irc-login-step-hook")

LEGACY_SCRAM_ATTRIBUTES = ("scram_sha256_salt", "scram_sha256_iterations",
                           "scram_sha256_stored_key", "scram_sha256_server_key")
LEGACY_SCRAM_PREFIX = "x3_scram_"   # X3's x3_scram_* and x3_scram_sha256_*


def check_providers(session):
    """Raise RuntimeError naming the providers Keycloak has not loaded; sends one GET."""
    _, info = session.request("GET", "/admin/serverinfo")
    spis = (info or {}).get("providers") or {}
    missing = ["%s/%s" % (spi, name) if spi in _HOOK_SPIS else name for spi, name in REQUIRED_PROVIDERS
               if name not in ((spis.get(spi) or {}).get("providers") or {})]
    if missing:
        raise RuntimeError("Keycloak has not loaded %s: install both jars (keycloak-irc-shim and "
                           "keycloak-webhook-spi) in providers/, run kc.sh build and restart Keycloak, "
                           "then run this again" % ", ".join(missing))


def ensure_role(session, realm, service_client=None):
    """Create the roles if missing; with service_client, grant them to that client's service account."""
    r = urllib.parse.quote(realm, safe="")
    roles = []
    for name, description in ROLES:
        path = "/admin/realms/%s/roles/%s" % (r, _q(name))
        status, role = session.request("GET", path, ok=(200, 404))
        if status == 404:
            session.request("POST", "/admin/realms/%s/roles" % r, {"name": name, "description": description})
            _, role = session.request("GET", path)
        roles.append(role)
    if service_client:
        _, clients = session.request("GET", "/admin/realms/%s/clients?clientId=%s&search=false"
                                     % (r, urllib.parse.quote(service_client, safe="")))
        client = next((c for c in clients if c["clientId"] == service_client), None)
        if client is None:
            raise RuntimeError("no client %r in realm %s" % (service_client, realm))
        _, account = session.request("GET", "/admin/realms/%s/clients/%s/service-account-user" % (r, client["id"]))
        mappings = "/admin/realms/%s/users/%s/role-mappings/realm" % (r, account["id"])
        _, current = session.request("GET", mappings)
        held = {m["name"] for m in current}
        missing = [{"id": role["id"], "name": role["name"]} for role in roles if role["name"] not in held]
        if missing:
            session.request("POST", mappings, missing)


def ensure_required_action(session, realm):
    """Register the irc-ecdsa-enroll required action if missing; make it enabled and not a default action."""
    r = _q(realm)
    path = "/admin/realms/%s/authentication/required-actions/%s" % (r, _q(ECDSA_ENROLL))
    status, action = session.request("GET", path, ok=(200, 404))
    if status == 404:
        session.request("POST", "/admin/realms/%s/authentication/register-required-action" % r,
                        {"providerId": ECDSA_ENROLL, "name": ECDSA_ENROLL_NAME})
        _, action = session.request("GET", path)
    if not action.get("enabled") or action.get("defaultAction"):
        session.request("PUT", path, dict(action, enabled=True, defaultAction=False))


def ensure_certfp_attribute(session, realm):
    """Declare x509_fingerprints in the User Profile: multivalued, view for user and admin, edit for nobody.

    The rest of the profile is sent back as it was read; nothing is sent when the declaration is already so.
    Other settings of an existing declaration (display name, validations, annotations) are kept.
    """
    path = "/admin/realms/%s/users/profile" % _q(realm)
    _, profile = session.request("GET", path)
    attributes = profile.setdefault("attributes", [])
    declared = next((a for a in attributes if a.get("name") == CERTFP_ATTRIBUTE), None)
    permissions = {"view": list(CERTFP_VIEW), "edit": list(CERTFP_EDIT)}
    if declared is None:
        attributes.append({"name": CERTFP_ATTRIBUTE, "displayName": CERTFP_DISPLAY_NAME,
                           "multivalued": True, "permissions": permissions})
    else:
        current = declared.get("permissions") or {}
        if (declared.get("multivalued") is True and sorted(current.get("view") or []) == sorted(CERTFP_VIEW)
                and sorted(current.get("edit") or []) == sorted(CERTFP_EDIT)):
            return
        declared["multivalued"] = True
        declared["permissions"] = permissions
    session.request("PUT", path, profile)


def ensure_event_listener(session, realm):
    """Add irc-certfp-mirror to the realm's event listeners, keeping the ones there; nothing is sent when present."""
    path = "/admin/realms/%s" % _q(realm)
    _, rep = session.request("GET", path)
    listeners = rep.get("eventsListeners") or []
    if CERTFP_LISTENER not in listeners:
        session.request("PUT", path, {"eventsListeners": listeners + [CERTFP_LISTENER]})


def _q(value):
    return urllib.parse.quote(value, safe="")


def placement_problem(executions, password_step, placement, ignore=()):
    """Why the IRC steps cannot go into this flow without changing what its other steps do; None when they can.

    The IRC steps are REQUIRED.  Keycloak runs the ALTERNATIVE steps of a level only when that level has
    no REQUIRED one, so a REQUIRED step put beside alternatives (a password form that is one of several
    ways to log in, say) silently switches the other alternatives off.  A level that already has a REQUIRED
    step is not changed by another one.  DISABLED steps and the `ignore` providers (the IRC steps
    themselves) do not count.
    """
    live = [e for e in executions if e.get("requirement") != "DISABLED" and e.get("providerId") not in ignore]
    passwords = [e for e in live if e.get("providerId") == password_step]
    if not passwords:
        return "it has no enabled %s step" % password_step
    if len(passwords) > 1:
        return ("it has %d %s steps, and the IRC steps can follow only one" % (len(passwords), password_step))
    if placement == LAST:
        level, where = [e for e in live if e["level"] == 0], "the top level of the flow"
    else:
        level, where = [e for e in _siblings(executions, passwords[0]) if e in live], "the level of its %s step" % password_step
    alternatives = [e for e in level if e.get("requirement") == "ALTERNATIVE"]
    if alternatives and not any(e.get("requirement") == "REQUIRED" for e in level):
        return ("%s has ALTERNATIVE steps and no REQUIRED one (%s); a REQUIRED step there would make Keycloak "
                "skip those alternatives" % (where, ", ".join(_label(e) for e in alternatives)))
    return None


def _label(execution):
    if execution.get("authenticationFlow"):
        return 'sub-flow "%s"' % execution.get("displayName")
    return execution.get("providerId") or execution.get("displayName") or "?"


def _tree(executions):
    """One line per execution: indented by level, its requirement, what it is, whether it has a configuration."""
    return ["%s%-11s  %s%s" % ("  " * (e.get("level", 0) + 1), e.get("requirement"), _label(e),
                               "  [configured]" if e.get("authenticationConfig") else "")
            for e in executions]


# What a binding's flow must hold for the IRC steps, by the realm's binding and by a client's override key.
_PLACEMENTS = {binding: (password_step, placement, steps) for _, binding, password_step, placement, steps in FLOW_COPIES}
_OVERRIDE_KEYS = {"browser": "browserFlow", "direct_grant": "directGrantFlow"}


def show_flows(session, realm):
    """Print the flows the realm binds for browser and direct-grant logins, and every client's override, as trees.

    Reads only, and needs neither jar.  A step's configuration is never printed, only that it has one.
    """
    r = _q(realm)
    _, rep = session.request("GET", "/admin/realms/%s" % r)
    _, flows = session.request("GET", "/admin/realms/%s/authentication/flows" % r)
    by_alias = {f["alias"]: f for f in flows}
    by_id = {f.get("id"): f for f in flows}

    def show(heading, alias, binding):
        flow = by_alias.get(alias)
        print('%s: "%s" (%s)' % (heading, alias, "no such flow" if flow is None
                                 else "built-in" if flow.get("builtIn") else "custom"))
        if flow is None:
            return
        _, executions = session.request("GET", "/admin/realms/%s/authentication/flows/%s/executions" % (r, _q(alias)))
        for line in _tree(executions):
            print(line)
        password_step, placement, steps = _PLACEMENTS[binding]
        present = [p for p in steps if any(e.get("providerId") == p for e in executions)]
        problem = placement_problem(executions, password_step, placement, ignore=steps)
        if problem:
            print("  IRC steps: cannot be placed: %s." % problem)
        elif present:
            print("  IRC steps: can be placed; already here: %s." % ", ".join(present))
        elif placement == LAST:
            print("  IRC steps: can be placed (%s, as the last top-level steps)." % ", ".join(steps))
        else:
            print("  IRC steps: can be placed (%s, directly after %s)." % (", ".join(steps), password_step))
        print()

    print("Realm %s" % realm)
    print()
    for _, binding, _, _, _ in FLOW_COPIES:
        show(binding, rep.get(binding), binding)
    overrides = []
    first = 0
    while True:
        _, clients = session.request("GET", "/admin/realms/%s/clients?first=%d&max=100" % (r, first))
        for c in clients:
            for key, flow_id in sorted((c.get("authenticationFlowBindingOverrides") or {}).items()):
                if flow_id:
                    overrides.append((c.get("clientId"), key, flow_id))
        if len(clients) < 100:
            break
        first += 100
    if not overrides:
        print("No client overrides a flow.")
    for client, key, flow_id in overrides:
        flow = by_id.get(flow_id)
        alias = flow["alias"] if flow else flow_id
        if key in _OVERRIDE_KEYS:
            show('client "%s" overrides %s' % (client, key), alias, _OVERRIDE_KEYS[key])
        else:
            print('client "%s" overrides %s: "%s"' % (client, key, alias))


def plan_flows(session, realm):
    """Check both bindings before anything is written;
    returns [(copy, binding, password step, placement, steps, flow to copy or None, whether to bind the copy)].

    A flow of the copy's name that the realm does not bind is what a run that stopped part-way leaves.
    It is taken over (not copied again, bound at the end) when its steps are the bound flow's, IRC steps
    aside; otherwise it is not this tool's and the run is refused.
    """
    r = _q(realm)
    _, rep = session.request("GET", "/admin/realms/%s" % r)
    _, flows = session.request("GET", "/admin/realms/%s/authentication/flows" % r)
    aliases = {f["alias"] for f in flows}
    plan = []
    for copy, binding, password_step, placement, steps in FLOW_COPIES:
        bound = rep.get(binding)

        def executions_of(flow):
            return session.request("GET", "/admin/realms/%s/authentication/flows/%s/executions" % (r, _q(flow)))[1]

        if bound == copy:
            source, bind = None, False
            executions = executions_of(copy)
        elif copy in aliases:
            source, bind = None, True
            executions = executions_of(copy)
            if _shape(executions, ignore=steps) != _shape(executions_of(bound)):
                raise RuntimeError("realm %s binds %s to %r, and the flow %r is not a copy of it (its steps "
                                   "differ); remove or rename %r and run this again"
                                   % (realm, binding, bound, copy, copy))
        else:
            source, bind = bound, True
            executions = executions_of(bound)
        if not any(e.get("providerId") == password_step for e in executions):
            raise RuntimeError("flow %r (the realm's %s) has no %s step"
                               % (copy if source is None else source, binding, password_step))
        problem = placement_problem(executions, password_step, placement, ignore=steps)
        if problem:
            raise RuntimeError("flow %r (the realm's %s) cannot take the IRC steps as it is: %s.  Nothing was "
                               "changed; --show-flows prints the realm's flows"
                               % (copy if source is None else source, binding, problem))
        plan.append((copy, binding, password_step, placement, steps, source, bind))
    return plan


def _shape(executions, ignore=()):
    """What makes two flows the same steps: each execution's level, provider, requirement and kind, in order.

    Sub-flow aliases are left out (a copy's sub-flows are renamed), and so are the `ignore` providers.
    """
    return [(e.get("level"), e.get("providerId"), e.get("requirement"), bool(e.get("authenticationFlow")))
            for e in executions if e.get("providerId") not in ignore]


def apply_flows(session, realm, plan):
    """Copy, put the IRC steps in place, and bind, as plan_flows decided."""
    r = _q(realm)
    for copy, _, password_step, placement, steps, source, _ in plan:
        if source is not None:
            session.request("POST", "/admin/realms/%s/authentication/flows/%s/copy" % (r, _q(source)),
                            {"newName": copy})
        if placement == LAST:
            _ensure_steps_last(session, r, copy, steps)
        else:
            after = password_step
            for step in steps:
                _ensure_step_after(session, r, copy, step, after)
                after = step
    bindings = {binding: copy for copy, binding, _, _, _, _, bind in plan if bind}
    if bindings:
        session.request("PUT", "/admin/realms/%s" % r, bindings)


def ensure_flows(session, realm):
    """Copy the realm's bound direct-grant and browser flows, put the IRC steps in place, bind the copies."""
    apply_flows(session, realm, plan_flows(session, realm))


def _ensure_step_after(session, r, flow, provider, after):
    """Make `provider` a REQUIRED execution directly after the `after` execution, in the same (sub-)flow."""
    path = "/admin/realms/%s/authentication/flows/%s/executions" % (r, _q(flow))

    def find():
        _, executions = session.request("GET", path)
        anchor = next((e for e in executions if e.get("providerId") == after), None)
        if anchor is None:
            raise RuntimeError("flow %r has no %s step" % (flow, after))
        siblings = _siblings(executions, anchor)
        return anchor, next((e for e in siblings if e.get("providerId") == provider), None), executions

    anchor, step, executions = find()
    if step is None:
        session.request("POST", "/admin/realms/%s/authentication/flows/%s/executions/execution"
                        % (r, _q(_parent_alias(executions, anchor, flow))), {"provider": provider})
        anchor, step, _ = find()
    for _ in range(64):   # each move swaps the step with one neighbour
        if step["index"] == anchor["index"] + 1:
            break
        move = "raise-priority" if step["index"] > anchor["index"] else "lower-priority"
        session.request("POST", "/admin/realms/%s/authentication/executions/%s/%s" % (r, step["id"], move))
        anchor, step, _ = find()
    else:
        raise RuntimeError("could not place %s after %s in flow %r" % (provider, after, flow))
    if step["requirement"] != "REQUIRED":
        session.request("PUT", path, dict(step, requirement="REQUIRED"))


def _ensure_steps_last(session, r, flow, providers):
    """Make `providers` REQUIRED executions of `flow`, each once, as its last top-level executions, in this order.

    One inside a sub-flow (where an earlier version put it after a nested password step) is removed.
    """
    path = "/admin/realms/%s/authentication/flows/%s/executions" % (r, _q(flow))

    def top():
        _, executions = session.request("GET", path)
        return executions, [e for e in executions if e["level"] == 0]

    executions, level0 = top()
    nested = [e for e in executions if e.get("providerId") in providers and e["level"] != 0]
    missing = [p for p in providers if not any(e.get("providerId") == p for e in level0)]
    for e in nested:
        session.request("DELETE", "/admin/realms/%s/authentication/executions/%s" % (r, e["id"]))
    for provider in missing:   # a new execution is appended at the end of the flow
        session.request("POST", "%s/execution" % path, {"provider": provider})
    if nested or missing:
        executions, level0 = top()
    # Last provider first: once it is last, moving an earlier one down never passes it.
    for offset, provider in enumerate(reversed(providers), start=1):
        for _ in range(64):   # each move swaps the step with one neighbour
            step = next(e for e in level0 if e.get("providerId") == provider)
            target = len(level0) - offset
            position = level0.index(step)
            if position == target:
                break
            move = "lower-priority" if position < target else "raise-priority"
            session.request("POST", "/admin/realms/%s/authentication/executions/%s/%s" % (r, step["id"], move))
            executions, level0 = top()
        else:
            raise RuntimeError("could not place %s last in flow %r" % (provider, flow))
        if step["requirement"] != "REQUIRED":
            session.request("PUT", path, dict(step, requirement="REQUIRED"))
            executions, level0 = top()


def _siblings(executions, anchor):
    """The executions of the (sub-)flow that holds `anchor`: the listing is depth-first, with levels."""
    i = executions.index(anchor)
    level = anchor["level"]
    start = i
    while start > 0 and executions[start - 1]["level"] >= level:
        start -= 1
    end = i
    while end + 1 < len(executions) and executions[end + 1]["level"] >= level:
        end += 1
    return [e for e in executions[start:end + 1] if e["level"] == level]


def _parent_alias(executions, anchor, flow):
    """The alias of the (sub-)flow that holds `anchor`; a sub-flow is listed under its alias."""
    if anchor["level"] == 0:
        return flow
    i = executions.index(anchor)
    while executions[i]["level"] >= anchor["level"]:
        i -= 1
    return executions[i]["displayName"]


def _is_legacy_scram(name):
    return name in LEGACY_SCRAM_ATTRIBUTES or name.startswith(LEGACY_SCRAM_PREFIX)


def drop_legacy_scram_attributes(session, realm, page=100):
    """Remove the legacy SCRAM verifier attributes from every user; print and return (users changed, users failed).

    A user the admin API refuses is reported on standard error by name, counted as failed, and the run goes on.
    """
    r = _q(realm)
    _, profile = session.request("GET", "/admin/realms/%s/users/profile" % r)
    policy = (profile or {}).get("unmanagedAttributePolicy")
    if policy not in ("ENABLED", "ADMIN_EDIT"):
        raise RuntimeError("realm %s: the unmanaged attribute policy is %s; the legacy attributes can be "
                           "removed only when it is ENABLED or ADMIN_EDIT" % (realm, policy or "off"))
    changed = failed = 0
    first = 0
    while True:
        _, users = session.request("GET", "/admin/realms/%s/users?briefRepresentation=false&first=%d&max=%d"
                                   % (r, first, page))
        if not users:
            break
        for listed in users:
            if not any(_is_legacy_scram(k) for k in (listed.get("attributes") or {})):
                continue
            user_path = "/admin/realms/%s/users/%s" % (r, listed["id"])
            try:
                _, user = session.request("GET", user_path)
                user["attributes"] = {k: v for k, v in (user.get("attributes") or {}).items()
                                      if not _is_legacy_scram(k)}
                session.request("PUT", user_path, user)
            except RuntimeError as e:
                print("error: user %s: %s" % (listed.get("username", listed["id"]), e), file=sys.stderr)
                failed += 1
                continue
            changed += 1
        first += len(users)
    print("removed legacy SCRAM attributes from %d user(s)" % changed)
    if failed:
        print("failed for %d user(s)" % failed)
    return changed, failed


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", required=True)
    p.add_argument("--realm", required=True)
    p.add_argument("--admin-user", required=True)
    p.add_argument("--admin-pass-env", required=True, help="name of the environment variable holding the admin password")
    p.add_argument("--service-client", help="client whose service account gets the roles")
    p.add_argument("--allow-http", action="store_true",
                   help="send the admin password over plain http to a host that is not this machine")
    p.add_argument("--show-flows", action="store_true",
                   help="print the realm's browser and direct-grant flows and every client's override, and stop; "
                        "changes nothing and needs neither jar")
    p.add_argument("--drop-legacy-scram-attributes", action="store_true",
                   help="remove the scram_sha256_* and x3_scram_* user attributes from every user")
    a = p.parse_args(argv)
    problem = None if a.allow_http else plain_http_problem(a.url)
    if problem:
        print("error: %s" % problem, file=sys.stderr)
        return 2
    password = os.environ.get(a.admin_pass_env)
    if password is None:
        print("environment variable %s is not set" % a.admin_pass_env, file=sys.stderr)
        return 2
    try:
        session = Session(a.url, a.admin_user, password)
        if a.show_flows:
            show_flows(session, a.realm)
            return 0
        check_providers(session)               # refuses before the first write
        flows = plan_flows(session, a.realm)   # so does this
        ensure_role(session, a.realm, a.service_client)
        ensure_required_action(session, a.realm)
        ensure_certfp_attribute(session, a.realm)
        ensure_event_listener(session, a.realm)
        apply_flows(session, a.realm, flows)
        if a.drop_legacy_scram_attributes:
            _, failed = drop_legacy_scram_attributes(session, a.realm)
            if failed:
                return 1
    except (RuntimeError, OSError, ValueError) as e:   # OSError: urllib's URLError, a refused or lost connection
        print("error: %s" % (e,), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
