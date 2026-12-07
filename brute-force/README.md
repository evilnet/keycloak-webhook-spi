# keycloak-irc-brute-force

A replacement for Keycloak's brute-force protector that counts failed password logins by where
they came from, so that strangers' failures do not lock an account's owner out.

## What it does

- Keycloak's own protector counts failures per account. Anyone who knows an account name can lock
  its owner out, and every IRC login reaches Keycloak from the IRC server's address.
- This module counts per account **and place**. A place where the owner logged in during the last
  30 days is "familiar" and stays open whatever strangers do. Strangers are stopped one address at
  a time, all strangers together per account at a higher limit, and one address guessing across
  many accounts at a limit of its own.
- For IRC logins the place is the end user's address, sent by the IRC server (X3, the fork ircd)
  in a header that Keycloak believes only from a client you mark as a relay.

What it does not do:

- It never disables an account. A lock is always temporary.
- Permanent lockout is not applied, even when the realm asks for it, and neither is the realm's
  second-factor failure limit (see [Realm settings](#realm-settings)).
- It does not protect an owner who has no familiar place. A login from a listed shared address
  or with no known address never becomes familiar (see [Shared addresses](#shared-addresses)), so
  for such an owner there is only the count of all strangers per account: whoever keeps guessing
  that account's password keeps it locked for them, as Keycloak's own protector would.
- An IPv6 address counts as its /64 (`ipv6-prefix`). Someone who holds a larger block has many
  such addresses (a /48 is 65,536 of them), so the limit for one address across accounts does
  not hold them; the per-account limit for all strangers still does.
- A login from a marked relay without an address (an older X3 or ircd, or one that has no
  address to send) is counted per account only, never under the relay's own address. A relay
  client that is not marked is another matter: see [Relay clients](#relay-clients).

## Install

Build the jar for the exact Keycloak version you run (Docker is the only requirement). From this
directory:

```sh
mkdir -p ~/.m2
docker run --rm --user "$(id -u):$(id -g)" -v "$HOME/.m2":/var/maven/.m2 -e MAVEN_CONFIG=/var/maven/.m2 \
    -v "$PWD":/w -w /w maven:3.9-eclipse-temurin-21 \
    mvn -q -Duser.home=/var/maven -Dkeycloak.version=26.8.2 package
```

The jar is `target/keycloak-irc-brute-force-1.0.0-SNAPSHOT.jar`. The module is built for and
checked against Keycloak 26.8.2 (both layers of the [upgrade check](#upgrading-keycloak)); 26.8.1
passes the interface layer. It does not build against 26.6 or older: 26.5 and older pass no
credential type with a login outcome, and 26.6 passes one as a plain string. Before building for
a version other than 26.8.2, run the upgrade check for it.

Before the jar goes in, mark every relay client (the client X3 uses and the clients the fork
ircds use) with `irc.relay` = `true`, as [Relay clients](#relay-clients) describes. The attribute
does nothing without the jar, so it is safe to set first; a relay client that is still unmarked
when the jar goes live has all its logins counted under its own address.

1. Copy the jar into Keycloak's `providers/` directory, next to the existing
   `keycloak-webhook-spi` jar.
2. If you start Keycloak with `start --optimized`, run `bin/kc.sh build` first. A plain `start`
   rebuilds by itself.
3. Restart Keycloak.

To confirm it is active:

- The start-up log has the module's settings line:
  ```
  INFO  [io.github.evilnet.keycloak.bruteforce.IrcBruteForceProtectorFactory] (main) irc-brute-force: settings shared-addresses=(none) pool-factor=3 familiar-ttl=2592000 source-limit=30 source-window=600 ipv6-prefix=64
  ```
- Server info (master realm, *Provider info*, or `GET /admin/serverinfo`) lists
  `bruteForceProtector` with two providers: `irc-brute-force` (order 100) and
  `default-brute-force-detector` (order 0). Keycloak uses the one with the highest order. The
  module's settings are listed there with their defaults.
- Keycloak warns that the module uses an internal SPI. On 26.4.7 the warning appeared in the
  output of `bin/kc.sh build`, and at start under `start-dev` (which builds as it starts); a
  `start --optimized` after the build did not print it again. On 26.8.2 it appears at start under
  `start-dev` as well. This is expected:
  ```
  KC-SERVICES0047: irc-brute-force (io.github.evilnet.keycloak.bruteforce.IrcBruteForceProtectorFactory) is implementing the internal SPI bruteForceProtector. This SPI is internal and may change without notice
  ```
  "Internal" means Keycloak may change this interface in any release. That is why the version is
  pinned and checked before every upgrade.

Right after install:

- Keycloak's own protector stored its counts and locks in the per-account record that the module
  uses for all strangers together, and the module reads them that way the moment the jar is
  live: an account Keycloak's own protector had locked is locked for all strangers, and right
  after install everyone is a stranger. To start clean, unlock all users right after install
  too, the same way as after removal (below).
- Nobody is familiar anywhere yet. Until each owner's next successful password login, every
  login is a first-time login, the owner's included: it counts per address, per address across
  accounts (unless `source-limit` is 0) and against the account's limit for all strangers, and
  the owner has no familiar place yet that stays open while those are locked.
  First-time logins for one account also go one at a time (see
  [Logins at the same moment](#logins-at-the-same-moment)): in a mass reconnect they wait for
  each other.

Much the same holds after a restart of a single-node Keycloak: see [Clusters](#clusters) for
what such a restart keeps and what it forgets.

To remove it:

1. Delete the jar, run `bin/kc.sh build` if you use `--optimized`, and restart. Keycloak's own
   protector is back. To switch back without removing the jar, start (or build, with
   `--optimized`) with `--spi-brute-force-protector--provider=default-brute-force-detector`.
2. Right away, unlock all users in every realm with Brute Force Detection on: in the admin
   console, *Users*, the ⋮ menu in the toolbar, *Unlock all users*; or
   `DELETE /admin/realms/<realm>/attack-detection/brute-force/users`. The module's count of all
   strangers per account is kept in Keycloak's own per-account record, and goes up to Max Login
   Failures × `pool-factor` (90 with the defaults: Keycloak's Max Login Failures is 30). Keycloak's
   own protector reads that record as its count against Max Login Failures alone (30), so
   accounts with strangers' failures can read as locked the moment it is back.

Everything else the module stored expires by itself.

## Settings

Set on the command line as `--spi-brute-force-protector--irc-brute-force--<name>=<value>`, or in
the environment as `KC_SPI_BRUTE_FORCE_PROTECTOR__IRC_BRUTE_FORCE__<NAME>` (upper case, `-`
becomes `_`), or in `conf/keycloak.conf` as `spi-brute-force-protector--irc-brute-force--<name>=<value>`.

| Name | Default | Meaning | Allowed |
|---|---|---|---|
| `shared-addresses` | empty | Addresses many people share, as comma-separated CIDRs (see [Shared addresses](#shared-addresses)). | IPv4 or IPv6 CIDRs |
| `pool-factor` | `3` | The per-account limit for all strangers together is Max Login Failures × this. | 1 to 1000 |
| `familiar-ttl` | `2592000` (30 days) | Seconds an address stays familiar after the owner's last successful login from it. `0`: nothing is ever familiar. | 0 to 2147483647 |
| `source-limit` | `30` | Failures from one address across all accounts, per `source-window`, before that address is refused for every account it is not familiar to. `0` turns this off. | 0 to 1000000 |
| `source-window` | `600` (10 minutes) | The window for `source-limit`, in seconds. | 1 to 2147483647 |
| `ipv6-prefix` | `64` | An IPv6 address counts as its first this many bits (by default, its /64). | 1 to 128 |

An IPv4 address written as IPv6 (`::ffff:192.0.2.1`) counts as the IPv4 address.

An invalid value stops Keycloak at start, with an error naming the setting both as you typed it
and as Keycloak passes it to the module:

```
ERROR: irc-brute-force: pool-factor=0 (poolFactor): must be at least 1
```

## Realm settings

The module acts only in realms with Brute Force Detection on, and uses that realm's settings
(Realm settings, Security defenses, Brute force detection). They now apply **per place**, not
per account:

| Realm setting | Under this module |
|---|---|
| Max login failures | Failures from one address for one account before that address is locked for that account. The per-account limit for all strangers together is this × `pool-factor` (30 and 90 with the defaults). |
| Wait increment, Max wait, Failure reset time, the linear or multiple strategy | As in Keycloak, applied to each address's count and to the strangers' count separately. |
| Quick login check milliseconds, Minimum quick login wait | As in Keycloak for each address's count: two failures from one address for one account within the Quick login check lock that address for that account for the Minimum quick login wait. **Not applied to the strangers' count**: that one locks only at Max login failures × `pool-factor`. With Keycloak's defaults (1000 ms, 60 s) two strangers' failures within a second would otherwise lock the account for every new address for a minute, and anyone could keep it that way with two requests a minute. What that gives up: someone who guesses from a new address every time is not slowed down after two fast tries, and is stopped at Max login failures × `pool-factor`. |
| Brute force mode "Lockout permanently" (or "...after temporary lockout") | Not applied: the temporary rules above apply instead, and the log says so once per realm: `irc-brute-force: realm <name> has Permanent Lockout on; this provider never disables a user and applies its temporary lockout rules only`. |
| Max temporary lockouts | Not used. |
| The second-factor failure limit (`maxSecondaryAuthFailures`, default 0: off) | Not applied. In Keycloak's own protector its only effect is to disable the account for good; this module keeps no second-factor count, and a wrong one-time code counts like any other failure (per address, strangers per account, per address across accounts). What that gives up: in a realm that sets the limit, someone who already has the password and guesses one-time codes is held by the temporary locks only and is never locked out for good. The log says so once per realm: `irc-brute-force: realm <name> has a second-factor failure limit; this provider never disables a user and applies its temporary lockout rules only`. |

Accounts disabled by Keycloak's permanent lockout before the module was installed stay disabled,
and are shown and re-enabled as before.

In a realm whose Max wait is above its Failure reset time, a lock on an account ends at the latest
once Failure reset time has passed since that account's last failure: Keycloak (26.8) drops the
per-account record then, and Keycloak's own locks end the same way.

The limit for one address across accounts is not a realm setting: it is `source-limit` per
`source-window`.

## Relay clients

A relay is a Keycloak client that sends logins on behalf of IRC users: the client X3 uses and the
clients the fork ircds use.

- Give each relay client the attribute `irc.relay` = `true`, before the jar goes in. The admin
  console does not show custom client attributes; set it with `kcadm.sh`:
  ```sh
  kcadm.sh update clients/<client uuid> -r <realm> -s 'attributes."irc.relay"=true'
  ```
- The relay sends the end user's address in the header `X-IRC-Client-Address`, as one IPv4 or IPv6
  address. A missing or unreadable header means "address unknown": that login counts per account
  only.
- The header is believed only on the password grant (`grant_type=password`) at the realm's token
  endpoint (`/realms/<realm>/protocol/openid-connect/token`), from a confidential client that
  authenticated in that request (with its secret), that is not bearer-only and that has
  `irc.relay` = `true`. Anywhere else the header is ignored and the login counts under the
  connection's own address, as for any web login.
- A relay client needs only *Direct access grants*. Turn *Standard flow*, *Implicit flow* and
  *OAuth 2.0 Device Authorization Grant* off.
- On Keycloak 26.6 and newer, a client whose service account calls the admin REST API needs the
  client scope `kc-admin-api`, or every admin call is answered 401; password logins are not
  affected. X3 calls it (account look-ups, auto-create, writeback), and so does the fork ircd
  (/REGISTER, certificate and SCRAM look-ups). Where the relay can ask for the scope, make it an
  optional scope that only the service account's token requests: that keeps the admin API's
  audience off end users' tokens. As a default scope it also lands on the tokens of end users
  who log in through that client, where it grants nothing without admin roles.

What a relay client that is not marked does once the jar is live: every login it sends counts
under the relay's own address, as if all its users logged in from that one place. So:

- A stranger's failures for an account, sent through that relay, lock that account for everyone
  who logs in through that relay, the owner included.
- `source-limit` failures in `source-window` from all users of that relay together (30 in ten
  minutes with the defaults) lock the relay's address for every account it is not yet familiar
  to. Right after install that is every account, so every password login through that relay is
  refused until the window ends.

When a confidential client that is not marked sends the header on the password grant, the module
logs a warning, once per client:

```
WARN  [io.github.evilnet.keycloak.bruteforce.IrcBruteForceProtector] (executor-thread-1) irc-brute-force: client <client id> in realm <realm> sent the X-IRC-Client-Address header on a password grant but is not marked as a relay: the header is ignored and every login it sends is counted under the connection's address (the relay's own). If it is a relay, set the client attribute irc.relay=true (logged once per client)
```

The warning appears only in a realm with Brute Force Detection on (with it off, Keycloak never
calls the module) and only on a login that names an existing account (Keycloak asks the module
about a user, so a login for an unknown name never reaches it). It is logged once per client on
each Keycloak node since that node started, and for at most 1000 clients.

A relay that sends no header (an older X3 or ircd) gives no such signal: check the attribute on
every relay client yourself. Any other client that sends the header where it is ignored (a
public client, the browser login) is logged once per client at debug level, naming the client
(seen with `--log-level=INFO,io.github.evilnet.keycloak.bruteforce:debug`). Neither line contains the
header's value.

`irc.relay` is a grant of trust, like a WEBIRC block in an ircd's configuration: a marked client
chooses the source of every login it sends. Unlike a WEBIRC block it lives in the realm, not in
the server's configuration, so it is held by whoever can make or edit a confidential client
there. On Keycloak 26.8.2 (tried):

- An admin with `manage-clients` can mark any client, and can read a relay's secret and send
  logins as that relay.
- A user with `create-client`, or anyone holding an initial access token (a `manage-clients`
  admin makes those), can register a new confidential client with the mark and the password
  grant through the client registration endpoint, and its header is believed.
- `view-clients` or `query-clients` alone can do neither.
- Anonymous client registration is refused as Keycloak ships (its Trusted Hosts policy). Opened
  to a trusted host, a registered client can carry the mark, but Keycloak's Consent Required
  policy makes it a client that needs user consent, which the password grant refuses, and the
  registrant cannot switch that off. A realm that removed both policies would let anyone at a
  trusted host make a relay.
- OpenID Connect dynamic registration cannot set a client attribute at all.

So give `create-client` and initial access tokens only to people you would let add a WEBIRC
block, and leave the anonymous registration policies in place. And the address a relay sends is
only as good as what its own gateways told it: an ircd passes on the address a WEBIRC gateway
names, so every WEBIRC block is part of the same chain of trust.

## Shared addresses

At some addresses many people log in from one address: IRCCloud, ZNC and other bouncer hosts,
carrier-grade NAT, universities, Tor exits, and loopback and local gateway addresses. Clients
that reach an ircd from 127.0.0.1 (a local web gateway without WEBIRC, an onion service) all
arrive as that one address. A stranger there sits at the owner's familiar address, and one
address's count would collect everyone's typos. List those ranges in `shared-addresses`. A login
from a listed address counts as "address unknown": per account only, at the higher limit, with no
per-address count and no familiar mark.

The price is that an owner who only ever logs in from listed addresses has no familiar place:
a stranger guessing at their account locks them out with it, for as long as the guessing goes
on. So list a range only when many people really share it. A client that can send the end
user's own address (a relay, see [Relay clients](#relay-clients)) needs no entry here.

X3 has a matching list, `keycloak_fail_shared_sources` in its config, so that X3's own
per-address limit skips the same addresses. The two lists are kept the same by hand.

## The reverse proxy in front of Keycloak

For web logins the module counts the address Keycloak sees. Before installing the jar, make sure
that address is the real client's:

- [ ] Keycloak trusts the proxy's forwarding headers (`proxy-headers=xforwarded`, or `forwarded`
      if your proxy sends `Forwarded`). If your Keycloak version has `proxy-trusted-addresses`,
      set it to the proxy's address.
- [ ] The internet-facing proxy **replaces** `X-Forwarded-For` with the address it sees. In nginx:
      `proxy_set_header X-Forwarded-For $remote_addr;` and not `$proxy_add_x_forwarded_for`.
- [ ] Keycloak's `hostname` is set to a fixed value.
- [ ] Check: log in on the web, then look at that user's *Sessions* tab in the admin console. It
      must show your real public address, not the proxy's.

Why replace and not append: with append, the client's own `X-Forwarded-For` text comes first, and
Keycloak takes the first entry (checked on 26.4.7: a request carrying
`X-Forwarded-For: 203.0.113.91, 203.0.113.92` is counted under 203.0.113.91). So a web client
chooses the address it is counted under. It could then pose as the owner's familiar address, or
make up a new address for every guess and get past the per-address and per-source limits. Append
is harmless without this module; it must be replace before the jar goes in.

## What an admin sees

- **Lock status and unlock.** The user's page in the admin console shows the user as temporarily
  locked when strangers' failures have locked the account for strangers, or when any address is
  locked for that user. *Unlock* (or `DELETE /admin/realms/<realm>/attack-detection/brute-force/users/<user id>`)
  releases all of it for that user. *Unlock all users* (*Users*, the ⋮ menu in the toolbar)
  releases everyone. The status's last failure is the account's last failure from any address.
  Its address (`lastIPFailure` in the REST answer) is the source the module counted it under:
  `?` for an unknown source (a relay login without an address, or a shared address).
- **Events.** With user events saved and `USER_DISABLED_BY_TEMPORARY_LOCKOUT` among the saved
  types, each lock is an event of that type whose `ipAddress` is the end user's address (for IRC
  logins, from the relay's header; an IPv6 address shows as its prefix in hex followed by
  `/<ipv6-prefix>`, `/64` by default; an unknown source shows as `?`) and whose details say which
  count locked: `irc_bf_record` = `pair` (one address for one
  account), `pool` (all strangers for one account) or `source` (one address across accounts),
  with `num_failures` and `not_before`. Keycloak's own `LOGIN_ERROR` events still show the relay's
  address for IRC logins.
- **Log.** Each refused login is logged at info level (`source=?` for an unknown source):
  `irc-brute-force: refused user=<id> source=<address> record=<pair|pool|source|in-flight> client=<client id>`.
- **When a record cannot be written.** If storing a login's outcome fails, the module logs
  `irc-brute-force: could not record a failed login for user <id> from <source>` or
  `irc-brute-force: could not record a successful login for user <id> from <source>` at error
  level, and counts nothing for that attempt, as Keycloak's own protector does.
- **When a record cannot be read.** If reading the counts fails at a login, the module does not
  refuse that login (Keycloak then checks the password as usual) and logs
  `irc-brute-force: could not read records for user <id> from <source>; not refusing` as a
  warning. A store that cannot be read therefore means no brute-force limit until it can.
- **A lock on one address only.** The user's lock status then says locked (`disabled` is true)
  with `failedLoginNotBefore` 0: that field is the lock for all strangers. When an address's own
  lock ends is in its lock event (`not_before`).
- **Source locks** (one address across accounts) have no manual release. They end by themselves
  `source-window` after that address's first counted failure.
- One known edge: an unlock that happens while a failed login for that user is being recorded may
  not take. If the user still shows as locked, click *Unlock* again.

## What it stores

- Per account: Keycloak's own per-account record, as without the module, and one small record
  beside it.
- Per counted failure from an address that is not familiar to the account: one record for that
  account and address, kept for the realm's Failure reset time (12 hours by default).
- Per familiar address of an account: one record, kept for `familiar-ttl`.
- Per address with failures: one record, kept for `source-window`.

A refused login writes nothing. So the records strangers can make for one account stop growing
once it is locked for strangers (at Max login failures × `pool-factor`, 90 with the defaults,
then about one more each time that lock ends), and those one address can make stop at
`source-limit` per `source-window`. On a cluster these records are copied to every node.

## Logins at the same moment

Since 26.8, Keycloak's own protector makes a second login for an account wait while one is
being checked (older versions refused it). This module makes a login wait only where it must:

- Logins from familiar addresses run in parallel freely; two from the same address go one at a
  time.
- First-time logins for one account go one at a time, and so do first-time logins from one
  address (across accounts).

A login that arrives while another one it must follow is being checked waits its turn and then
goes on as usual: two connections of one user that log in at the same moment both get in. The
wait is at most 5 seconds. A login that has waited that long is refused like a wrong password
and nothing is counted. On IRC through a fork ircd, that ircd caches such a refusal as a refused
login for its negative-cache time (`SASL_NEGCACHE_TTL`, 60 s by default), so there the retry
succeeds once that time has passed on that server.

The waiting happens on one node. On a cluster each node keeps its own turns, as Keycloak's own
protector does.

## Upgrading Keycloak

The module uses an internal Keycloak interface, so:

1. Pin prod Keycloak to an exact version (image tag or install), so no restart brings in a
   version nobody checked.
2. Before an upgrade, run, from the repository root:
   ```sh
   brute-force/check-keycloak.sh <new version>
   ```
   It needs Docker and network access to Docker Hub (the images `maven:3.9-eclipse-temurin-21`
   and `curlimages/curl:8.11.0`, and `postgres:17-alpine` with `--postgres`), quay.io (`quay.io/keycloak/keycloak:<new version>`) and Maven
   Central (that version's Keycloak jars and Maven's plugins). It takes four to five minutes and
   cleans up after itself: everything it creates is named `ircbf-check-<random>-…`, it publishes
   no port and touches no other container. It leaves the images it pulled in Docker, and what
   the build downloaded (that version's Keycloak jars, Maven's plugins) in `~/.m2`.
3. Exit status 0: build the jar with `-Dkeycloak.version=<new version>` and install it with the
   new Keycloak. Anything else: do not upgrade yet, and follow
   [When a run fails](#when-a-run-fails).

What the two layers do:

- **Interface** (no server). Builds and unit-tests the module against that version's jars, so a
  changed or removed method fails to compile. Then compares the signatures of the Keycloak types
  the module relies on with a baseline kept in `check/baseline/`, and reads that version's
  bytecode for two facts no signature shows: the token endpoint authenticates the client before
  it handles the grant, and the console's unlock removes the per-user record directly. Run it
  alone with `--interface`.
- **Behaviour** (a real server). Starts that version's official image with the jar and drives
  logins and the admin API through every rule in this README: the owner at a familiar address
  stays open while strangers are locked, relay headers count only where they should, the console
  shows and releases locks, a lock ends when its time is up, parallel logins, a restart, and so
  on. Run it alone with `--behaviour`; one check with `--only <check name>`. The server runs as
  `start-dev` (its built-in H2 database). With `--postgres` it runs as a production `start`
  against a PostgreSQL container, which is closer to a real install: run that too before an
  upgrade if your Keycloak uses PostgreSQL.

What the FAIL lines mean:

- `FAIL build` or `FAIL interface build`: the module does not compile, or its unit tests fail,
  against that version.
- `FAIL interface <type>` followed by a diff: Keycloak changed a type the module relies on. The
  text after the type says what the module uses it for.
- `FAIL interface TokenEndpoint...` or `FAIL interface AttackDetectionResource...`: Keycloak no
  longer calls things the way the module's trust rules assume.
- `FAIL <check name>`: the module behaves differently on that version. The message says what was
  expected and what happened.

Always run both layers. The interface layer cannot see every change that matters: Keycloak 26.8
began dropping the per-account record once its last failure is older than the Failure reset
time, a change in `keycloak-model-infinispan`, outside every baseline, and only the behaviour
layer caught it (the module was changed to keep the record alive).

Relay operators will see one change in their logs from Keycloak 26.6 on: the password grant
answers a wrong password, and a login this module refuses, with HTTP 400 (`invalid_grant`)
instead of 401. The two still look the same.

### When a run fails

Do not upgrade Keycloak until a run on the new version exits 0. When a run fails, go through
these steps in order:

1. Any `FAIL build`, `FAIL interface build`, `FAIL interface TokenEndpoint...`,
   `FAIL interface AttackDetectionResource...` or `FAIL <check name>`: stop. This goes to a
   developer; nothing here can be accepted.
2. `FAIL interface` for `BruteForceProtector`, `BruteForceProtectorFactory`,
   `UserLoginFailureModel`, `UserLoginFailureProvider` or `SingleUseObjectProvider`: stop. This
   goes to a developer, even when the module does not call the changed method and even when
   every behaviour check passes. These types are how Keycloak calls the module, or they hold the
   module's counts, and Keycloak itself may call what changed.
3. `FAIL interface` for any other type: you may accept it only if both of these hold.
   1. No line the diff adds or removes is a member the module calls. Of the members in the
      baseline files, the module calls exactly these:

      | Type | Members the module calls |
      |---|---|
      | `RealmModel` | `isBruteForceProtected`, `isPermanentLockout`, `getMaxSecondaryAuthFailures`, `getFailureFactor`, `getWaitIncrementSeconds`, `getMaxFailureWaitSeconds`, `getQuickLoginCheckMilliSeconds`, `getMinimumQuickLoginWaitSeconds`, `getMaxDeltaTimeSeconds`, `getBruteForceStrategy` |
      | `KeycloakModelUtils` | `runJobInTransaction(KeycloakSessionFactory, KeycloakContext, KeycloakSessionTask)` |
      | `EventBuilder` | the constructor `EventBuilder(RealmModel, KeycloakSession)`, `event(EventType)`, `ipAddress(String)`, `user(String)`, `detail(String, String)`, `success()` |
      | `EventType` | `USER_DISABLED_BY_TEMPORARY_LOCKOUT` |
      | `Details` | `REASON`, `NUM_FAILURES`, `NOT_BEFORE` |
      | `KeycloakTransactionManager` | `enlistAfterCompletion` |
      | `AbstractKeycloakTransaction` | `commitImpl`, `rollbackImpl` (the module overrides them) |
      | `KeycloakContext` | `getClient()`, `getAuthenticationSession()`, `getConnection()`, `getUri()` (no argument), `getHttpRequest()` |
      | `KeycloakUriInfo` | `getPath()` (no argument) |
      | `HttpRequest` | `getDecodedFormParameters()`, `getHttpHeaders()` |
      | `ClientConnection` | `getRemoteAddr()` |
      | `Time` | `currentTimeMillis()` |
      | `BruteForceProtectorSpi` | none (Keycloak takes the option names and the warning from it; the behaviour layer's `provider-active` shows a change there) |
      | `RealmRepresentation$BruteForceStrategy` | every value: the module reads any value other than `MULTIPLE` as linear, so any change touches it |

      The baseline files of the filtered types hold only members whose names the module uses,
      so most lines you see are in this table; other overloads and setters that share a name
      are not.
   2. Every behaviour check in the same run printed `PASS` (the run with no layer flag runs
      both layers; the behaviour layer runs even when the interface layer fails).
4. If both hold, accept and re-check:
   ```sh
   brute-force/check-keycloak.sh --interface --accept <new version>
   git diff brute-force/check/baseline     # only the change you just read
   brute-force/check-keycloak.sh <new version>
   ```
   If that last run exits 0, commit the new baseline and go ahead with the upgrade. If not, throw
   the baseline away (`git checkout brute-force/check/baseline`) and send it to a developer.
5. In any doubt, send it to a developer. `--accept` never writes anything when the module does
   not build against that version or a bytecode fact fails.

A worked example: `--interface 26.4.7` against the baseline taken from 26.8.2 (2026-12-05).

- Exit 1. `FAIL interface build`: the module does not compile, because 26.4.7's
  `BruteForceProtector` has `failedLogin` and `successfulLogin` without the set of credential
  types, and its `RealmModel` has no `getMaxSecondaryAuthFailures()`. Step 1: a developer's.
- The diffs agree. `FAIL interface org.keycloak.services.managers.BruteForceProtector` shows the
  two methods with four arguments instead of five, and `UserLoginFailureModel`
  (no second-factor counters) and `UserLoginFailureProvider` (no `updateWithLatestRealmSettings`)
  differ too: step 2 would send those to a developer even on their own.
  `FAIL interface org.keycloak.models.RealmModel` shows `get`/`setMaxSecondaryAuthFailures`
  missing (the getter is in the table: not acceptable), and `ClientConnection.getRemoteAddr()` is
  abstract instead of a default method (in the table too).
- Verdict: 26.4.7 is older than this module supports.

## Clusters

The module keeps its counts where Keycloak keeps its own: the per-account record, and
Keycloak's single-use object store, so every node sees them. A failed login is counted in the
login's own request and committed with it, as Keycloak's protector does since 26.8. A successful
login is noted (its address becomes familiar, the count for that address ends) only once its
request has committed, so a login that fails at a later step leaves no familiar mark. The
same-moment guard and the locks that keep two updates of one count apart are per node, as
Keycloak's own guard is. Two nodes updating the same count at the same moment can lose one of
the two updates, so across nodes a limit can be passed by a few attempts. The same goes for an
account's first failure arriving on two nodes at once: each node starts that account's counts
afresh, and the address count of one of the two failures is dropped.

What a restart forgets depends on where Keycloak keeps each record. With persistent login
failures (the default since 26.8) the per-account record, which holds the count of all
strangers, is a database row and outlives a restart; the single-use object store, which holds
the per-address counts, the familiar addresses and that count's clock, does not on a single
node. So after such a restart an account's lock for all strangers can still be on while every
owner counts as a stranger until their next successful login, and is refused with the
strangers until that lock ends: unlock all users after a restart if that matters to you. (Tried
on 26.8.2; the upgrade check restarts the server to see it.)
