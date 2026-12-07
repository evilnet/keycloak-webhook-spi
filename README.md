# Keycloak Webhook Event Listener SPI

A reusable Keycloak extension that sends admin and user events to configurable webhook endpoints.

## What the two jars provide

The repository builds two jars.  `keycloak-webhook-spi` ("the webhook jar") holds the webhook
listener and what lets IRC servers log users in against Keycloak alone, so an LDAP directory can
be retired.  `keycloak-irc-shim` ("the shim jar", `shim/`) is small and holds the names a realm's
stored data carries, so the realm keeps working while the webhook jar is out; see "The shim jar".
Install both.  Each piece, with its id and the section that describes it (the jar is the webhook
jar unless the row says otherwise):

| Piece | Id | Section |
|---|---|---|
| Event listener sending admin and user events to the ircd | `webhook-events` | Quick Start, Configuration Options, Event Formats, Consumer contract |
| Verify-only password hash providers for `{MD5}` (X3) and `{SSHA}` (OpenLDAP); **shim jar** | `x3-md5`, `ldap-ssha` | Legacy password hashes |
| SCRAM-SHA-256 verifier credential type | `irc-scram-sha256` | SCRAM verifier |
| Password policy that makes the verifier when a password is set; the name and its iteration count are the **shim jar's**, making the verifier is the webhook jar's | `scramSha256` | SCRAM verifier, The shim jar |
| Authenticator making the verifier at password login, and removing legacy attribute verifiers that no longer match; the step's name is the **shim jar's**, what it does the webhook jar's | `irc-credential-sync` | SCRAM verifier, Legacy attribute verifiers, The shim jar |
| Authenticator refusing the password grant of an account that is not fully set up, with the reasons; the step's name is the **shim jar's**, what it does the webhook jar's | `irc-account-state` | Account state, Password grant: why an account was refused, The shim jar |
| ECDSA P-256 public key credential type | `irc-ecdsa-pubkey` | ECDSA keys |
| Required action for adding an ECDSA key from the account page | `irc-ecdsa-enroll` | ECDSA keys |
| TLS client certificate credential type, one per certificate | `irc-certfp` | Certificates |
| Event listener keeping the user attribute `x509_fingerprints` equal to the certificate credentials | `irc-certfp-mirror` | Certificates |
| Realm resource `irc`: `GET /realms/{realm}/irc/credentials/{username}` (role `irc-read-credentials`), and `PUT`/`GET /realms/{realm}/irc/certfp/{username}` and `DELETE /realms/{realm}/irc/certfp/{username}/{sha512}` (role `irc-manage-certfp`) | `irc`, roles `irc-read-credentials`, `irc-manage-certfp` | Read endpoint, Certificates |
| Realm set-up tool (roles, login flows, required action, User Profile declaration, listener) | `tools/irc_realm_setup.py` | Read endpoint, SCRAM verifier, ECDSA keys, Certificates |
| Tool loading `{MD5}` and `{SSHA}` hashes from an LDIF export | `tools/import_ldap_hashes.py` | Loading LDAP password hashes |

## Deployment order

The webhook jar changes how a realm behaves as soon as it is live, so do these in this order.

1. **Before anything, look for existing values in the `x509_fingerprints` user attribute of the
   realm.**  Once the webhook jar manages certificates, that attribute is derived from the users'
   `irc-certfp` credentials.  A value with no credential behind it is overwritten at that user's
   next certificate add or removal, and it is never in `certFingerprints`, so it stops working for
   login as soon as the IRC servers check that list (step 5).  Such a value cannot be turned into
   a credential: a credential also needs the certificate's SHA-512, which only the certificate
   itself gives.  List the users who have one, and have each add the certificate again from IRC
   once the IRC servers can do that (see "Certificates").
2. **Install both jars and set the realm up.**  Copy both jars to `providers/`, run `kc.sh build` and
   restart Keycloak (see "Deploy").  Add `scramSha256` to the realm's password policy.  Then run
   `tools/irc_realm_setup.py` for the realm (see "Read endpoint" for the command).  It creates the
   roles `irc-read-credentials` and `irc-manage-certfp` and grants both to the service client given
   with `--service-client`; copies the flows the realm has bound for direct grant and browser logins
   to `irc direct grant` and `irc browser`, puts the IRC steps in them and binds the copies to the
   realm; registers and enables the required action `irc-ecdsa-enroll`; declares `x509_fingerprints`
   in the User Profile; and adds the `irc-certfp-mirror` event listener to the realm's event
   listeners.  **The listener must stay enabled.**  The tool first checks that Keycloak has loaded
   both jars and changes nothing if not; a run that stopped part-way can be run again.  On a realm
   whose login flows were customised, run it with `--show-flows` first (see "Read endpoint"): it
   refuses a flow whose other steps the IRC steps would change.
3. **From the moment the webhook jar is live, before any IRC server changes:** it no longer writes the
   old attribute-form SCRAM verifier (`scram_sha256_*`, `x3_scram_*`), and it removes a user's old
   ones when their password changes or when they no longer match at a password login (see "Legacy
   attribute verifiers").  An IRC server that still reads those attributes has no SCRAM verifier for
   such a user until it reads the endpoint instead; password logins keep working.  So switch the
   IRC servers to the endpoint promptly after step 2.
   **This starts at the restart with this webhook jar, not at the set-up tool, in a realm whose password
   policy already has `scramSha256`** (a realm that used the earlier version does).
   There, do not install this version until the IRC servers can read the endpoint: every user who
   changes their password in between is left without SCRAM for as long as that takes.
4. **For an LDAP-federated realm:** the LDAP provider's "Validate password policy" switch decides
   whether a password change made through Keycloak refreshes the verifier at once (on) or only at
   the user's next password login (off, Keycloak's default).  See "SCRAM verifier".
5. **The IRC servers:** read credentials and account state from the endpoint; for certificate logins
   check `certFingerprints` in the endpoint's reply (a server that only searches the attribute does
   not get the protection against a stale value); and refuse a certificate lookup that finds two
   users.  This is work on the IRC server and is not part of these jars.
6. **Only after every IRC server has stopped reading the old attributes:** run
   `tools/irc_realm_setup.py ... --drop-legacy-scram-attributes`.  It removes them from every user
   and prints how many users it changed.  It needs the realm's unmanaged-attribute policy to be
   `ENABLED` or `ADMIN_EDIT` (see "Legacy attribute verifiers").
7. **Retiring the LDAP directory.**  Before the maintenance window, while the directory is still
   connected: take the census of hash schemes in the directory (the `ldapsearch` command under
   "Loading LDAP password hashes"), run the LDAP provider's "Sync all users" so that every
   directory user exists in Keycloak, and run `tools/import_ldap_hashes.py` as a dry run on an
   export, to find the entries that will not load while they can still be fixed.  In the window:
   back up Keycloak's database; block password changes (in the IRC services and in Keycloak); take
   the final LDIF export; unlink the users from the LDAP provider (Keycloak's "Unlink users", which
   keeps the accounts and their ids and drops their LDAP passwords) and remove the provider; then
   run the tool as a dry run, and again with `--apply`.  From the unlink until the load finishes,
   password logins fail.  Only
   `{MD5}` and `{SSHA}` hashes are loaded; other schemes are reported as `unsupported:<scheme>` and
   not loaded.  After the load, a user's SCRAM verifier is not served again until that user's next
   password login (so a client that only does SCRAM must log in once with PLAIN).  See "Loading LDAP
   password hashes".

## Features

- Sends Admin Events (user management, group membership, credentials) via HTTP POST
- Sends User Events (login, credential changes) via HTTP POST
- Configurable event filtering (the events the Nefarious ircd acts on by default, or all events)
- Shared secret authentication via `X-Webhook-Secret` header
- Exponential backoff retry on failures
- Async delivery to avoid blocking Keycloak operations

## Quick Start

### Build

```bash
mvn -f shim/pom.xml clean install      # the shim jar first; the webhook jar compiles against it
mvn clean package                      # the webhook jar
```

### Deploy

```bash
# Copy the JARs to Keycloak providers directory
cp target/keycloak-webhook-spi-1.0.0-SNAPSHOT.jar /opt/keycloak/providers/
cp shim/target/keycloak-irc-shim-1.0.0-SNAPSHOT.jar /opt/keycloak/providers/

# Rebuild Keycloak (required for new providers)
/opt/keycloak/bin/kc.sh build

# Restart Keycloak
```

### Configure

Via environment variables:
```bash
KC_SPI_EVENTS_LISTENER_WEBHOOK_EVENTS_URL=http://nefarious:9090/keycloak-webhook
KC_SPI_EVENTS_LISTENER_WEBHOOK_EVENTS_SECRET=your-shared-secret
KC_SPI_EVENTS_LISTENER_WEBHOOK_EVENTS_RETRY_COUNT=3
KC_SPI_EVENTS_LISTENER_WEBHOOK_EVENTS_SEND_ALL_EVENTS=false
```

The URL setting is a comma-separated list, and every event is posted to every URL with
its own retries.  One reachable ircd is enough: each receiver verifies the signature,
dedupes by the event id, relays the event to every server linked to it, and catches a
server up on the events it missed when it links back.  Listing a hub (or a few) covers
that hub being down; listing every ircd is the most reliable, not a requirement.

Or via keycloak.conf:
```properties
spi-events-listener-webhook-events-url=http://nefarious:9090/keycloak-webhook
spi-events-listener-webhook-events-secret=your-shared-secret
spi-events-listener-webhook-events-retry-count=3
spi-events-listener-webhook-events-send-all-events=false
```

The URL parameter accepts comma-separated values to deliver events to multiple endpoints independently.

### Enable

In Keycloak Admin Console:
1. Go to Realm Settings > Events > Event Listeners
2. Add `webhook-events` to the list

## Configuration Options

| Option | Environment Variable | Default | Description |
|--------|---------------------|---------|-------------|
| url | KC_SPI_...URL | (none) | Target webhook URL(s), comma-separated for multi-endpoint |
| secret | KC_SPI_...SECRET | (none) | Shared secret for X-Webhook-Secret header |
| retry-count | KC_SPI_...RETRY_COUNT | 3 | Number of retry attempts |
| send-all-events | KC_SPI_...SEND_ALL_EVENTS | false | Send all events (vs the ones the ircd acts on) |

## Event Formats

### Admin Events

Keycloak admin events are forwarded as they are, plus nothing: the subject of a
`USER` event is named only by the uuid in `resourcePath`.

```json
{
  "id": "event-uuid",
  "time": 1234567890000,
  "realmId": "realm-uuid",
  "resourceType": "USER",
  "operationType": "DELETE",
  "resourcePath": "users/<user-uuid>",
  "representation": "{...}",
  "authDetails": {
    "userId": "<acting admin uuid>",
    "ipAddress": "192.168.1.1",
    "realmId": "master",
    "clientId": "admin-cli"
  }
}
```

`representation` is present when Keycloak recorded one (create: the full user;
update: the fields that changed, so `enabled` appears only when it changed;
delete and actions: absent).  `authDetails` names the acting admin, never the
subject; consumers must not read it as the subject.

### User Events

Sent for: UPDATE_CREDENTIAL, REMOVE_CREDENTIAL, UPDATE_PASSWORD, RESET_PASSWORD

User events are forwarded with the event's own fields, mapped onto
`resourceType`/`operationType` like an admin event; credential-change events
additionally carry the user's `username` at the root.  No payload carries the
SCRAM-SHA-256 verifier: an IRC server reads it from the read endpoint (below).

```json
{
  "id": "event-uuid",
  "time": 1234567890000,
  "realmId": "realm-uuid",
  "type": "UPDATE_CREDENTIAL",
  "resourceType": "CREDENTIAL",
  "operationType": "UPDATE",
  "userId": "user-uuid",
  "username": "alice",
  "clientId": "account",
  "ipAddress": "192.168.1.1",
  "sessionId": "session-uuid",
  "details": {
    "credential_type": "password"
  }
}
```

## Consumer contract: the Nefarious ircd

The only consumer is the Nefarious ircd (`ircd/sasl_webhook.c`, via the vendored
`kc_webhook` parser).  What it needs per event:

| Event | Subject | What the ircd does |
|---|---|---|
| `USER` / `DELETE` on `users/<uuid>` | `resourcePath` uuid | purges its auth caches by id, deauths the sessions it can name (below), or disconnects local sockets when `WEBHOOK_KILL_ON_DELETE` is on |
| `USER` / `UPDATE` on `users/<uuid>` with `enabled:false` | uuid (and `representation.username` when full) | same, as a disable (`WEBHOOK_KILL_ON_DISABLE`) |
| `USER` / `ACTION` `users/<uuid>/reset-password` | uuid | purges its auth caches by id |
| `USER` / `DELETE` or `ACTION` on `users/<uuid>/credentials/<id>` | uuid | purges its auth caches by id |
| `USER` / `DELETE` or `UPDATE` on any other sub-resource of the user (federated identity, consent, ...) | -- | nothing: it is not the user |
| credential change user events | root `username` | purges its auth caches by name |
| everything else | -- | logged, ignored |

The ircd resolves the uuid against the Keycloak id it stores for every client
that logged in through its own Keycloak SASL and every positive-cache entry (the
ID token's `sub`, compact form), so no username is needed on admin events.  A
session is deauthed when something names its account: the payload's own
`username` (synthetic events, a full representation), the account of a client
carrying the id, or the account of a cache entry the id purge dropped.  A session
that was authenticated through X3, or behind a legacy hop, or restored from the
bouncer database carries no id; a real (nameless) event does not reach it, and
the ircd logs a warning naming the id.

Every delivery carries `X-Webhook-Signature: t=<unix seconds>,v1=<hex>` (HMAC-SHA256 over
`<t>.<body>` with the shared secret) beside `X-Webhook-Secret`, and every payload carries
`realmName`.  A consumer that checks them (the Nefarious ircd does) refuses an unsigned,
stale (outside its window, 300 s by default) or other-realm delivery, and a played-back
copy of an accepted event (same event id, a signature no newer than the last accepted
one); this SPI's own retry of an accepted event, signed again with a newer `t`, is
answered 200 and not acted on again, so a lost answer never applies an event twice.

## The shim jar

A realm's stored data names providers: its password policy names `scramSha256`, its login flows
name the steps `irc-account-state` and `irc-credential-sync`, and a stored password names the
algorithm that verifies it.  Keycloak cannot do without a provider that stored data names:

- with `scramSha256` in a realm's password policy and no jar providing it, Keycloak 26.4.7
  answers every request to that realm with 500, the admin API for the realm included, and
  Keycloak 26.8.2 does not start at all (`Password policy not found`);
- a login through a flow that names a step Keycloak has not loaded answers 500;
- a password stored as `x3-md5` or `ldap-ssha` is refused as wrong without its provider.

So those names live in a jar of their own, `keycloak-irc-shim`, which is small and uses only
Keycloak's provider interfaces (nothing from `keycloak-services`); the ones it uses have gained
methods between Keycloak 15 and 26.8 but lost or changed none.  It holds:

- **the `scramSha256` password policy** with its iteration count.  It never refuses a password.
  It hands each password set to the webhook jar, which makes the verifier;
- **the login steps `irc-account-state` and `irc-credential-sync`**, as a flow names them and the
  admin console shows them.  What each does is the webhook jar's;
- **the two legacy password hash providers**, complete: they need nothing from the webhook jar.

**The shim jar must always be installed.**  The webhook jar may be taken out and put back, say
when it does not work on a new Keycloak version yet.  While it is out (tried on Keycloak 26.4.7
and 26.8.2, with the realm bound to the flow copies and with only a client's direct grant
overridden):

- every login works: password grants, browser logins, passwords still stored as a legacy hash.
  Passwords can be set, and the admin API and the account page work.  Each step that finds the
  webhook jar missing succeeds and says so in the log once; the policy says so at each password
  set;
- an account that is not fully set up is still refused on the password grant, by Keycloak itself
  (`invalid_grant`, "Account is not fully set up"), without `irc_state` and `irc_reasons`;
- the IRC endpoints answer 404, so IRC logins by SCRAM, ECDSA key or certificate have nothing to
  read;
- no SCRAM verifier is made.  A password set in that time has no verifier served until the user's
  next password login after the webhook jar is back;
- the account page does not list the IRC credential types, and the realm's `irc-certfp-mirror`
  listener is logged as missing at each event.  Do not remove certificate credentials through the
  admin API in that time: nothing corrects `x509_fingerprints` (not tried).

Put the webhook jar back, run `kc.sh build` and restart: everything works again, with no set-up
to repeat.  If the webhook jar fails while it is loaded, by no longer linking against the Keycloak
it runs in, the shim treats that step or password set as if the jar were out (covered by unit
tests, not provoked in a running Keycloak).

## Legacy password hashes

When an LDAP directory is retired, its password hashes can be loaded into Keycloak
and still verify, so nobody needs a password reset.  The shim jar registers two
verify-only password hash providers:

| Algorithm id | Source | `secretData.value` | `secretData.salt` |
|---|---|---|---|
| `x3-md5` | X3's unsalted `{MD5}` | base64 of the 16-byte MD5 | `""` |
| `ldap-ssha` | OpenLDAP `{SSHA}` | base64 of the 20-byte SHA-1 | base64 of the salt bytes |

Both use `hashIterations` 1.  Load them as a pre-hashed credential on an existing
user (the user id is kept):

```json
{"type": "password",
 "secretData": "{\"value\":\"Xr4ilOzQ4PCOq3aQ0qbuaQ==\",\"salt\":\"\"}",
 "credentialData": "{\"hashIterations\":1,\"algorithm\":\"x3-md5\"}"}
```

A password that contains non-ASCII characters may have been hashed from its
ISO-8859-1 or its UTF-8 bytes, so both are tried; the ISO-8859-1 attempt is made only
when every character typed is in ISO-8859-1 (a character outside it would otherwise
stand in for `?`).  That attempt covers a password typed in a UTF-8 client: Keycloak
decodes the grant's form as UTF-8, so a client that sends the password as raw Latin-1
bytes is refused, and it is the IRC server's job to transcode such a password to UTF-8
before the grant.  So for such a password two spellings match one hash (the character typed in
a UTF-8 client, and the two characters its Latin-1 bytes look like when read as UTF-8).
The providers never produce hashes: after the first successful login Keycloak re-hashes the
password to the realm's hashing policy, and the legacy hash is gone.  For the same reason neither
may be named as the realm's hash algorithm (`hashAlgorithm(x3-md5)` in the password policy): no
password could be set.

### Loading LDAP password hashes

`tools/import_ldap_hashes.py` (standard library only, Python 3.9+) reads an LDIF export of
the directory and loads each user's `{MD5}` or `{SSHA}` hash into the Keycloak user that was
linked to that directory entry, through the admin API, in the form above.  Export the users with
`ldapsearch -LLL` (its `userPassword::` base64 lines and plain `userPassword:` lines are both
read).  It works in two steps, one before the users are unlinked and one after:

```bash
export KC_ADMIN_PASS=...
# 1. while the users are still linked: record which Keycloak user each entry is linked to
tools/import_ldap_hashes.py --ldif users.ldif --url https://kc.example --realm myrealm \
    --admin-user admin --admin-pass-env KC_ADMIN_PASS --record-links links.json
# 2. after "Unlink users": a dry run, then the load, both by that record
tools/import_ldap_hashes.py ... --links links.json             # dry run: changes nothing
tools/import_ldap_hashes.py ... --links links.json --apply     # loads the hashes
```

**Why two steps.**  A user name cannot tell a former LDAP user from another account of that name.
If the directory has `uid=foo` and Keycloak has a `foo` that never came from the directory (the
sync skips such an entry), matching by name would load the directory's password onto that other
account.  While a user is linked, Keycloak keeps the entry's DN on it (`LDAP_ENTRY_DN`); "Unlink
users" removes that attribute but keeps the user's id (tried on Keycloak 26.4.7 and 26.8.2).  So
the link is recorded before the unlink, and the load afterwards goes by user id.  An entry that
was not recorded is `not-recorded` and is never loaded.  `links.json` holds DNs, user ids and user
names, no hashes.

`--match-by-username` matches by name instead, for a realm where no such clash can exist.  The
tool refuses `--apply` unless one of `--links` and `--match-by-username` is given.

**Before the maintenance window, while the directory is still connected:**

1. Run the LDAP provider's "Sync all users".  A directory entry Keycloak never imported has no
   Keycloak user, and once the provider is removed it can no longer be imported.
2. Take the scheme census (the `ldapsearch` command below).
3. Take an export and run the tool with `--record-links`.  It only reads.  Each entry is
   `recorded`, `no-such-user`, or `not-linked-to-this-entry` (a user of that name exists but is not
   linked to this entry: another account, or the same uid elsewhere in the directory).  Fix what
   can be fixed now, and run it again until the counts are what you expect.  It refuses a file
   that has an entry twice, and two entries that are linked to one user.

**In the window ("Deployment order", step 7):** back up Keycloak's database, block password
changes (IRC services and Keycloak), take the final LDIF export, run `--record-links` once more
if users were added since, unlink the users from the LDAP
provider (Keycloak's "Unlink users": the accounts and their ids stay, their LDAP passwords go) and
remove the provider, then run the tool with `--links` as a dry run (the entries now show as
`would-load`) and with `--apply`.  Until the load finishes, password logins fail.  After it, the
original passwords log in, and a user's SCRAM verifier is not served again until that user's next
password login (the loaded hash changes the password the verifier is bound to), so a client that
only does SCRAM must log in once with PLAIN.

Before it loads anything, `--apply` checks that Keycloak has the hash providers the entries need
(`x3-md5`, `ldap-ssha`) and stops if not: without the shim jar the load would succeed, the users
could not log in, and a second run would skip them as `already-has-password`.  Only the credential
is written to a user, nothing else of the account.

**The way back is the database backup:** restoring it brings the provider and the users' links
back.  Nothing else has been tried.

**Afterwards:** Keycloak re-hashes a loaded password at that user's next password login.  An
account that never logs in with its password again keeps the loaded hash, for `x3-md5` an
unsalted MD5, for as long as it exists.  This counts them, in Keycloak's database:

```sql
SELECT count(*) FROM credential
 WHERE type = 'password' AND (credential_data LIKE '%x3-md5%' OR credential_data LIKE '%ldap-ssha%');
```

The only way to end it is to remove those passwords after a date of your choosing, after which
such a user has to reset their password.

A user still linked to a user-storage provider is not loaded: it is reported `linked`.
`--allow-linked` loads such users anyway, which freezes their passwords, because Keycloak asks
the directory only about a user who has no local password: a password changed in the directory is
then refused and the old one still logs in; a password reset through Keycloak answers 204, yet the
new password is refused and the old one still logs in; a later run reports
`already-has-password`, so it cannot refresh the hash; and the user's SCRAM verifier is not served
until their next password login.

It prints one line per outcome with its count, never a hash:

| Outcome | Meaning |
|---|---|
| `recorded` | `--record-links`: the entry's Keycloak user was written to the links file |
| `not-linked-to-this-entry` | `--record-links`: a user of that name exists but is not linked to this directory entry |
| `not-recorded` | `--links`: the entry is not in the links file; never loaded |
| `loaded` (`would-load` without `--apply`) | the hash was loaded |
| `linked` | the user is still linked to a user-storage provider (LDAP); not loaded unless `--allow-linked` |
| `already-has-password` | the user has a password credential; left alone, so a second run loads nothing |
| `no-such-user` | no Keycloak user of that name |
| `no-password` | the entry has no `userPassword` |
| `unsupported:<scheme>` | another scheme (`{CRYPT}`, ...), no scheme prefix, a `{MD5}`/`{SSHA}` value that is not a valid hash (`unsupported:{MD5}(malformed)`; X3's older `$SEED` hashes show up this way and need a password reset), several values (`unsupported:(several values)`), or a base64 value that does not decode (`unsupported:(undecodable)`); not loaded |
| `failed` | the admin API refused that user; the reason is printed on standard error by user name, and the run goes on |

Exit status: 0 when no user failed, 1 when at least one did, 2 on a usage error or when
the admin login or the connection fails (a connection lost part-way first prints the counts of
what was done until then).  The admin password comes from the environment
variable named by `--admin-pass-env`, never the command line.  Both tools refuse a plain `http://`
URL unless it points at this machine (`localhost`, a loopback address), because the admin password
and token would cross the network in clear; `--allow-http` overrides that.  Neither follows a
redirect.  Both tools log in again during a
long run (before the admin token expires, or when a request answers 401), so a large file is
not cut off by the master realm's token lifespan (60 s by default).

To see which schemes the directory holds before exporting (this prints scheme names and
counts only, no hashes; it reads every `userPassword` from the directory, so use `ldaps://` or add
`-ZZ` for StartTLS unless you run it on the directory host itself; `{CRYPT}` and other schemes the tool reports as unsupported show up
here):

```bash
ldapsearch -x -LLL -o ldif-wrap=no -H ldap://HOST -D 'ADMIN_DN' -W -b 'USERS_BASE' \
  '(userPassword=*)' userPassword \
| awk '/^userPassword:: /{cmd="echo " $2 " | base64 -d"; cmd | getline v; close(cmd); print v}
       /^userPassword: /{print $2}' \
| sed -E 's/^(\{[^}]+\}).*/\1/; t; s/.*/(no scheme prefix)/' | sort | uniq -c
```

## Docker Integration

### Custom Keycloak Image

```dockerfile
FROM quay.io/keycloak/keycloak:26.4.7

COPY keycloak-webhook-spi-1.0.0-SNAPSHOT.jar keycloak-irc-shim-1.0.0-SNAPSHOT.jar /opt/keycloak/providers/

RUN /opt/keycloak/bin/kc.sh build
```

### Docker Compose with Build

```yaml
services:
  keycloak-spi-build:
    image: maven:3.9-eclipse-temurin-17
    volumes:
      - ./keycloak-webhook-spi:/build
      - keycloak_providers:/providers
    command: >
      sh -c "cd /build && mvn -q -f shim/pom.xml install -DskipTests && mvn -q package -DskipTests &&
             cp target/*.jar shim/target/*.jar /providers/"

  keycloak:
    image: quay.io/keycloak/keycloak:26.4.7
    depends_on:
      keycloak-spi-build:
        condition: service_completed_successfully
    volumes:
      - keycloak_providers:/opt/keycloak/providers
    environment:
      - KC_SPI_EVENTS_LISTENER_WEBHOOK_EVENTS_URL=http://nefarious:9090/keycloak-webhook
      - KC_SPI_EVENTS_LISTENER_WEBHOOK_EVENTS_SECRET=your-shared-secret
    command: start-dev

volumes:
  keycloak_providers:
```

## Broader Use Cases

While written for the Nefarious ircd, this SPI can be used for:

- **Audit/SIEM**: Forward all events to security monitoring systems
- **User Provisioning**: Trigger external workflows on user creation
- **Analytics**: Track authentication patterns and usage metrics
- **Alerting**: Send login failures to Slack/Discord/PagerDuty

Set `send-all-events=true` and configure multiple webhook targets via comma-separated URLs.

## Account state

An IRC account is reported as `ok`, `incomplete` or `disabled`, with reason codes.
A disabled user is `disabled` (reasons `["disabled"]`) whatever else is pending.
Otherwise the reasons, in this order, are: `verify_email`, `update_password`, `configure_totp`,
`update_profile`, `verify_profile`, `terms_and_conditions` (from the user's required actions),
any other action as `action:<alias lowercased>` (sorted), `email_missing`, `email_unverified`.
No reasons means `ok`.

The required actions are those stored on the user and those Keycloak adds only at login (for
example `verify_email` for an unverified email in a realm that verifies emails, `verify_profile`
for a profile the realm finds incomplete).  Both the read endpoint and the password grant count
both kinds, so they give the same state; password expiry is the one exception (see "Read endpoint").

Two realm attributes switch the email rules on (both default `false`):
`irc.requireEmail` (the user must have an email) and `irc.requireVerifiedEmail`
(the user must have a verified email).  A user with no email (null or empty) gets
`email_missing` when either is on; a user with an unverified email gets `email_unverified`
when `irc.requireVerifiedEmail` is on.  The two email reasons never appear together.
Both attributes apply to every client of the realm that uses the password grant (the realm's
direct-grant flow is `irc direct grant`), not only to IRC.

## Read endpoint

`GET /realms/{realm}/irc/credentials/{username}` returns what an IRC server needs for a login.
The caller sends a bearer token whose realm roles include `irc-read-credentials`:
no token is 401, a token without the role is 403.  The username is matched case-insensitively
and the path segment is percent-decoded.  An unknown user is 404 with body
`{"error": "user_not_found"}`, and so is a client's service account (`service-account-<client>`),
which is no IRC account.  The response is sent with `Cache-Control: no-store`.

```json
{"id": "<uuid>", "username": "alice", "state": "ok", "reasons": [], "locked": false, "secondFactors": [],
 "scram": {"salt": "<b64>", "iterations": 4096, "storedKey": "<b64>", "serverKey": "<b64>"},
 "certFingerprints": ["<64 uppercase hex>"]}
```

`scram` is left out when the user has no SCRAM verifier, when the verifier no longer matches
the user's current password, when the user has a second factor (see "Second factor" below), or
while the account is locked (see "Lockout" below).
`locked` is always present: whether the realm's brute-force detection has the account locked.
`secondFactors` is always present: the kinds of second factor the user has in Keycloak, `otp`
(a one-time code) and `webauthn` (a security key), `[]` when there is none.  `ecdsaPublicKey` (the user's ECDSA key as canonical PEM, see
"ECDSA keys" below) is present only when the user has one.  `certFingerprints` is always
present: the SHA-256 of each of the user's certificates (see "Certificates" below), `[]` when
there are none.  The response carries the StoredKey and ServerKey by design; the
endpoint never logs them.

`state` and `reasons` (see "Account state") are what a password login would find at that moment.
The endpoint runs the realm's required-action triggers for the user, the same ones the password
grant runs, so an action Keycloak adds only at login is reported before any password login has
happened.  The read changes nothing: the triggers run in a transaction of their own that is
always rolled back, so an action a login would store on the user (`verify_email`) is reported
but not stored.

Password expiry (the password policy "Expire Password") is left to the password login.  Keycloak
applies it only to a login that checked a password, and the endpoint checks none.  The password
grant refuses an expired password with `update_password` and stores that action on the user;
only from then on does the endpoint report it.  Until then a SCRAM, ECDSA or certificate login
is not refused for an expired password.

Create the roles (and give them to the IRC server's service account), and put the login steps in
the realm's flows (see "Password grant: why an account was refused" and "SCRAM verifier" below),
with the realm set-up tool, which is idempotent
and uses only the Python standard library:

```bash
SETUP_PASS=... tools/irc_realm_setup.py --url https://kc.example --realm myrealm \
    --admin-user admin --admin-pass-env SETUP_PASS --service-client ircd
```

Before it changes anything the tool checks two things and exits 1 with one line if either fails:
that Keycloak has loaded both jars' providers (it names the missing ones), and that the realm's
bound flows can be copied.  A run that stopped part-way (a lost connection, a refusal) can be run
again: a flow named `irc direct grant` or `irc browser` that the realm does not bind yet is taken
over when its steps are those of the bound flow, with or without IRC steps, and is then finished
and bound.  A flow of either name with other steps is not the tool's: it exits 1 and says so;
remove or rename that flow and run the tool again.

**A realm with customised login flows.**  Look before changing anything:

```bash
tools/irc_realm_setup.py --url https://kc.example --realm myrealm \
    --admin-user admin --admin-pass-env KC_ADMIN_PASS --show-flows
```

This only reads, and needs neither jar installed.  It prints the flows the realm binds for browser
and direct-grant logins, and the flow of every client that overrides one, each as a tree of its
steps with their requirements (a step's configuration is never printed, only that it has one), and
says for each whether the IRC steps can be placed in it:

```
browserFlow: "passwordless browser" (custom)
  ALTERNATIVE  auth-cookie
  ALTERNATIVE  sub-flow "login"
    ALTERNATIVE  auth-username-password-form
    ALTERNATIVE  webauthn-authenticator-passwordless
  IRC steps: cannot be placed: the level of its auth-username-password-form step has ALTERNATIVE
  steps and no REQUIRED one (...); a REQUIRED step there would make Keycloak skip those alternatives.
```

The IRC steps are REQUIRED, and Keycloak runs the ALTERNATIVE steps of a level only when that
level has no REQUIRED one.  So a step put beside a password form that is one of several ways to
log in would switch the others off, without any error.  The tool refuses such a flow before it
changes anything, as it refuses a flow with more than one password step.  A client that overrides
a flow does not use the realm's flow: the tool lists it but does not set it up.

## Password grant: why an account was refused

Keycloak refuses the password grant of an enabled account with pending required actions with
HTTP 400 and one fixed message, whatever is pending.  The authenticator `irc-account-state`
("IRC account state"), placed at the end of the direct-grant flow, refuses such an account
itself, with Keycloak's own two fields and the account state (see "Account state" above):

```json
{"error": "invalid_grant", "error_description": "Account is not fully set up",
 "irc_state": "incomplete", "irc_reasons": ["verify_email"]}
```

`error` and `error_description` are exactly Keycloak's, so an IRC server that does not know the
two new fields behaves as before.  `irc_reasons` is in the order "Account state" gives.

- It runs only once every factor the flow demands is satisfied, at the point where Keycloak
  applies its own required-action check.  A wrong password gets Keycloak's
  `Invalid user credentials` and no reason.  An account with a second factor (OTP) gets
  Keycloak's own answer until that factor is supplied: the right password without the code is
  refused exactly as a wrong password is, with no reason; the reasons come only with the
  password and a valid code.  An account whose second factor the flow cannot check is refused
  with `second_factor` (see "Second factor" under "SCRAM verifier").
- A disabled account is refused before the password step by Keycloak's own username step
  (`Account disabled`), with or without the right password; that is unchanged and carries no
  `irc_*` fields.
- Before applying the rule it evaluates the realm's required-action triggers for the user, as the
  password grant itself does after the flow, so an action Keycloak adds at login is named too:
  for example `verify_profile` for a user whose profile the realm's user profile finds incomplete
  (such as a user without an email when the profile requires one).
- The email rules (`email_missing`, `email_unverified`) apply only when the realm turns them on.
- The refusal records the login event error Keycloak records (`resolve_required_actions`), and
  like Keycloak's own refusal it does not count as a failed login for brute-force detection.
- A complete account gets its token as before.

The realm set-up tool makes `irc-account-state` and then `irc-credential-sync` the last two
top-level steps of `irc direct grant`, REQUIRED, after every other step of the flow (the
conditional OTP sub-flow, and anything a custom flow adds), so an account refused here does not
reach the verifier sync.  The step is not put in `irc browser`: a browser login shows Keycloak's
own required-action screens.  A realm an earlier version of the tool set up is brought to this
layout on the next run.

## SCRAM verifier

The verifier is a credential of type `irc-scram-sha256` (SHA-256, 16-byte salt), bound to the
password it was derived from.

**Iteration count.**  The count is the value of the `scramSha256` password policy: `scramSha256`
alone means 4096, `scramSha256(n)` means n, from 4096 to 10000000 (a value outside that is
refused when the policy is saved).  The endpoint hands each user's count to the IRC server with
the verifier, so nothing else has to change with it.  What the count buys: whoever obtains
verifiers (the role `irc-read-credentials` reads any user's) can guess passwords offline, at a
cost per guess that grows with the count.  What it costs: every SCRAM login makes the user's
client compute that many HMACs, and Keycloak computes them once at each password set and once
at each password login.  A changed count applies to a user from their next password set or
password login; until then their existing verifier stays valid.

Keycloak sees a plaintext password at two moments, and the verifier is made at both:

- **Password set through Keycloak** (admin reset, account console, required action,
  registration) when the realm's password policy includes `scramSha256`.  The policy never
  rejects a password.  The verifier is stored once the new password is saved: for a user with
  a local password, when that password changed; for an LDAP-linked user, when the new password
  validates against the directory.  Nothing is stored when the change is refused or fails, and
  an existing verifier stays as it was.
- **Password login**, by the authenticator `irc-credential-sync` ("IRC credential sync"):
  last in the direct-grant flow (after any second factor, so it runs only for a complete
  login), and directly after the username/password form in the browser flow (only that form's
  request carries the password).  It derives a verifier when the user has none for
  the current password, or when the stored one is not a verifier of the password just proven
  (this is what repairs an LDAP-linked user whose password changed in the directory).  It
  never fails a login, and a login that proved no password changes nothing.  The verifier is
  written after the login's transaction has committed, and only once the password just proven is
  checked again and is still the user's: a login racing a password change stores nothing.

A verifier can also be loaded through the admin API, as a credential of type `irc-scram-sha256`
in a user update (`secretData` `{"storedKey", "serverKey"}`, `credentialData` `{"salt",
"iterations"}`, all base64 but the count).  It is stored only when well formed: both keys 32
bytes, a salt of 8 to 128 bytes, 4096 to 10000000 iterations.  Anything else is refused with 400
and changes nothing, and a stored verifier that is not well formed is never served.  Keycloak
cannot check that a loaded verifier belongs to the user's password; the user's next password
login through the IRC flows replaces one that does not.

**Who can load one.**  Loading a verifier gives the account a second password for IRC, and it
goes through the user update, which Keycloak guards with the right to manage the user, not with
the right to reset passwords.  For an admin with the `manage-users` role that is no difference:
they can reset the password as well.  With fine-grained admin permissions it can be one: an admin
who may manage a user but was explicitly denied *reset-password* can still load an IRC verifier
for a password they know, and the user sees nothing change.  The jar does not check
reset-password here.  If you hand out those two permissions separately, treat "manage" as
including "set the IRC password".

A password loaded pre-hashed through the admin API has no verifier until the user's first
password login.  An LDAP-linked user has no local password for the verifier to follow, so after
a password change made in the directory alone the old verifier is still served until the user
next logs in through Keycloak.  The same holds for a password change made through Keycloak
when the LDAP provider's "Validate password policy" switch is off (Keycloak's default): the
change goes to the directory without reaching any password policy, so the verifier is refreshed
only at the user's next password login.  Turn the switch on to refresh it at once.

The realm set-up tool also puts `irc-credential-sync` in place: it copies the flows the realm
has bound for direct grant and browser logins (the built-in ones or custom ones) to
`irc direct grant` and `irc browser`, adds the step as REQUIRED (in `irc direct grant` last,
after `irc-account-state`; in `irc browser` directly after the username/password form, in the
same sub-flow), and binds both copies to the realm.  If a
bound flow has no password step, the tool exits 1 and changes nothing.  The step is also what
makes the account page list the IRC login entry (read-only).  The copies are copies: they do not
follow later edits to the flows they were copied from, nor the changes a Keycloak upgrade migrates
into the built-in flows.

### Second factor

A user who has a second factor in Keycloak cannot be reached by a password alone on IRC.

- **SCRAM** proves the password only, and the IRC server checks it by itself.  So the read
  endpoint serves no verifier for a user with a second factor; `secondFactors` says which kinds
  the user has.  The verifier is still kept in step with the password (in the browser flow it is
  derived when the username/password form succeeds), and is served again at the next password
  login once the user has no second factor any more.
- **A password grant** (what an IRC server does for PLAIN) is refused with the reason
  `second_factor` unless the flow itself checked the factor:

  ```json
  {"error": "invalid_grant", "error_description": "Second factor required",
   "irc_state": "second_factor", "irc_reasons": ["second_factor"], "irc_second_factors": ["webauthn"]}
  ```

  Keycloak's own OTP step checks a one-time code when the grant carries one (`totp`), and such
  a login is complete; without the code Keycloak refuses it as it refuses a wrong password.  A
  flow with no OTP step does not check it, and nothing in a password grant can check a security
  key: those are refused as above, after the password proved right.
- **Logins by ECDSA key or certificate**, and the browser sign-in behind OAUTHBEARER, are not
  affected: `state` stays what it is, and Keycloak's browser flow asks for every factor itself.

A passkey for passwordless login (`webauthn-passwordless`) is not a second factor here: it stands
in for the password in the browser.

### Lockout

Keycloak's brute-force detection locks an account for a time after wrong passwords, and refuses
every password login while the lock is on.  SCRAM is checked by the IRC server from the verifier
alone, so the read endpoint asks the realm's brute-force protector, reports `locked`, and serves
no verifier while it is true.  `state` and `reasons` stay what they are: the account itself is in
order, and logins by ECDSA key or certificate are not held back by a lock that wrong passwords
caused.  With brute-force detection off in the realm, `locked` is always `false`.  A user
disabled by Keycloak's permanent lockout is `locked` too, and `disabled` like any disabled user.

What this does not do:

- A wrong SCRAM proof is refused by the IRC server and never reaches Keycloak, so it is not
  counted there.  Guessing through SCRAM is limited by the IRC server alone; `locked` only
  stops serving the verifier once guesses through Keycloak (PLAIN, the web) have locked the
  account.
- The endpoint is asked for a user, not for a login from somewhere.  A protector that locks per
  place (the `brute-force` module in this repository: strangers are locked while the owner's
  familiar addresses stay open) answers it with the lock for all strangers.  While that lock is
  on, the owner can still log in with PLAIN from a familiar address, but not with SCRAM.

### Legacy attribute verifiers

Earlier versions kept the verifier in user attributes, and IRC servers deployed before the
credential still read them: `scram_sha256_{salt,iterations,stored_key,server_key}`, then X3's
`x3_scram_*` and `x3_scram_sha256_*` with the same suffixes.  The webhook jar never leaves one it knows
is for a different password:

- a password set through Keycloak removes every legacy attribute when it stores the new
  verifier;
- a password login checks each family present against the password just proven and removes the
  ones that do not match or cannot be read, keeping the ones that match (servers that still read
  attributes need them); when that password is no longer the user's by then (a password change
  committed after the login), it removes nothing.

The removal runs after the verifier is stored, in a transaction of its own, so a failed removal
never undoes or prevents the verifier or the password change.  It writes to Keycloak's own
database, where these attributes live, so it also works for a user linked to a READ_ONLY LDAP
provider.

Run `--drop-legacy-scram-attributes` (it removes those attributes from every user and prints how
many users it changed) only after every IRC server has stopped reading them.  It needs the
realm's unmanaged attribute policy to let an admin edit them (`ENABLED` or `ADMIN_EDIT`).  A user
the admin API refuses is reported on standard error by name and counted; the run goes on, prints
how many users failed, and the tool exits 1.

## ECDSA keys

A user can log in on IRC with an ECDSA P-256 key (SASL ECDSA-NIST256P-CHALLENGE).  The public
key is a credential of type `irc-ecdsa-pubkey`, at most one per user: storing a key replaces the
one there was.  It holds no secret; its `credentialData` is `{"publicKey": "<PEM>"}`, and the
read endpoint returns the same PEM as `ecdsaPublicKey`.

A key is accepted in any of three forms, with surrounding whitespace ignored: a PEM
`PUBLIC KEY` block, the base64 of the DER SubjectPublicKeyInfo, or the base64 of the raw point
(33-byte compressed, as `ecdsatool` prints it, or 65-byte uncompressed).  It is stored as one
canonical PEM (`-----BEGIN PUBLIC KEY-----`, base64 in 64-character lines, trailing newline),
the form OpenSSL's `PEM_read_bio_PUBKEY` reads.  Anything else is refused: a key on another
curve, a point that is not on P-256, input longer than 1024 characters, and anything that is not
a key.

- **The user** adds a key from the account page, which lists "IRC login (ECDSA key)" with a
  set-up action, the required action `irc-ecdsa-enroll` ("IRC: add an ECDSA key"): a form with
  one field, `publicKey`.  A key that is not accepted shows the form again with
  `irc-ecdsa-invalid-key`; the submitted text is not shown back.  As for any action started from
  the account page, Keycloak first asks a user whose login is older than the action's maximum
  authentication age (5 minutes by default) to log in again.  The user can remove the key there
  too.
- **An admin** can load a key through the admin API as a credential
  (`{"type": "irc-ecdsa-pubkey", "credentialData": "{\"publicKey\": \"...\"}"}`, any accepted
  form); a value that is not accepted is answered 400 and leaves the user's key as it was.
  Loading a key gives whoever holds its private half a login to the account.  Like a loaded SCRAM
  verifier it goes through the user update, which needs the right to manage the user, not the
  right to reset passwords (see "Who can load one" under "SCRAM verifier").

Changing the password does not revoke the key: it stays valid across a password change until it
is removed or replaced.

The realm set-up tool registers `irc-ecdsa-enroll` and enables it (it is not a default action, so
no user is asked for a key at login).  The account page lists the type only because
`irc-credential-sync` (in the flows the tool binds) names it as an optional reference category;
without that step in an enabled flow the entry is not shown.

## Certificates

A user can log in on IRC with a TLS client certificate (SASL EXTERNAL).  Each certificate is a
credential of type `irc-certfp`, one per certificate, named by two digests of its DER in
uppercase hex without separators: the SHA-512, its name in IRCv3 `draft/client-cert`, and the
SHA-256, by which the ircd and X3 look a certificate up.  It holds no secret: `credentialData` is
`{"sha256": "<64 hex>", "sha512": "<128 hex>"}` and `userLabel` is the name the user gave the
certificate (1 to 64 bytes of UTF-8, no control characters).  Nobody types a fingerprint: only the
IRC server, which saw the user connect with the certificate, adds one.

The IRC server manages them with a bearer token whose realm roles include `irc-manage-certfp`
(no token is 401, a token without the role is 403, checked before the user is looked up; an
unknown user or a client's service account is 404 `{"error": "user_not_found"}`; replies are sent
with `Cache-Control: no-store`):

- `PUT /realms/{realm}/irc/certfp/{username}` with `{"sha256": "...", "sha512": "...", "name": "..."}`:
  201 added; 200 already present (both digests match one of the user's certificates; its name is
  kept, a repeated add never renames); 409 `{"error": "taken"}` when another user of the realm
  holds the SHA-256; 409 `{"error": "name_in_use"}` when the user has another certificate of that
  name (compared trimmed and without regard to letter case, as Keycloak compares credential
  names); 400 `{"error": "bad_fingerprint"}` for a digest that is not uppercase hex of
  its length, or when exactly one of the two digests matches a certificate the user already has;
  400 `{"error": "bad_name"}`.  A success carries the entry, as in the list below.  Two errors
  share 409 and two share 400, so an IRC server tells them apart by `error`, not by status.
- `DELETE /realms/{realm}/irc/certfp/{username}/{sha512}`: 204, or 404 `{"error": "not_found"}`
  (also for a value that is not a well-formed SHA-512).
- `GET /realms/{realm}/irc/certfp/{username}`:
  `{"certificates": [{"sha512": "...", "sha256": "...", "name": "...", "createdDate": <ms>}]}`, oldest first.

A reply carries a certificate's `name` only when it passes the name rule above; otherwise it carries
the fixed placeholder `(invalid name)`.  Keycloak's own label routes (the account REST API's
`PUT .../account/credentials/{id}/label` and the admin API's `userLabel` route) store any name, and an
IRC server may put the name on a line.

The role `irc-manage-certfp` lets its holder attach a certificate to any account, which amounts to
logging in as any user by certificate, so it belongs only to the IRC servers' service account.
A certificate stays valid across a password change: changing the password does not revoke it.

An admin can also load one through the admin API as a credential
(`{"type": "irc-certfp", "userLabel": "<name>", "credentialData": "{\"sha256\": ..., \"sha512\": ...}"}`);
it goes through the same checks (400 for a malformed pair or name, 409 for a certificate another
user holds, nothing changed for one the user already has).  Loading a certificate gives whoever
holds its key a login to the account.  Like a loaded SCRAM verifier it goes through the user
update, which needs the right to manage the user, not the right to reset passwords (see "Who can
load one" under "SCRAM verifier").

The user sees the certificates on the account page ("IRC login (certificate)") and can remove
them there; there is no set-up action, so the entry is shown only to a user who has one.  Adding
one from the account page (a required action reading the certificate the browser presented and
calling the same code) is a possible later addition.

**The attribute `x509_fingerprints` is an index derived from the credentials.**  After every add
and removal it is rewritten to exactly the SHA-256 values of the user's `irc-certfp` credentials
(one value each, 64 uppercase hex); the ircd's login lookup searches it.  The rewrite is part of
the same transaction as the change: if it fails, the change is undone too.  It is written through
Keycloak's own user storage, so it also works for a user linked to a READ_ONLY LDAP provider.

- Removal through the IRC endpoint rewrites it directly.  Removal on the account page (the
  account REST API and the account console's `delete_credential` action) and through the admin
  API (`DELETE /admin/realms/{realm}/users/{id}/credentials/{credentialId}`) does not reach this
  code, so the event listener **`irc-certfp-mirror`** rewrites it, in the same transaction, when
  those removals send their event.  It reconciles on any credential removal of the user.  If the
  rewrite fails it marks the transaction for rollback, so the removal is undone; the page may still
  report success.  The set-up tool adds the listener to the realm's event listeners, keeping the
  others, and **it must stay enabled**: without it those removals leave the removed certificate's
  SHA-256 in the attribute.
- A stale value lasts until a certificate is actually added or removed for that user (or, with the
  listener enabled, any credential of theirs is removed); a repeated or refused add does not rewrite
  the attribute.
- **An IRC server must check `certFingerprints` in the read endpoint**, which is computed from the
  credentials, never from the attribute: accept a certificate login only when the presented SHA-256
  is in that list.  For a server that does, a value that is ever stale in the attribute fails
  closed; a server that only searches the attribute does not get that protection.
- **Values already in the attribute are overwritten**, including values with no credential behind
  them: the attribute is derived, never typed.  Before deploying, check for existing
  `x509_fingerprints` values (for example certificates set by hand) and enrol them as credentials,
  or they disappear at that user's next credential change.
- **Nobody can edit it, admins included**: the user sees it, the account REST API refuses a change
  with `error-user-attribute-read-only`, and so does the admin API (400), while an admin-API user
  update that leaves it out (for example `"attributes": {}`) keeps it.  An admin adds or removes the
  credential instead.
- A certificate is `taken` when another user's attribute holds its SHA-256, so a value with no
  credential behind it on another user blocks the real owner with 409 until it is cleared.
- Certificate changes run one at a time per realm.  The check, the write and the rewrite of the
  attribute are several steps, so every add, removal and rewrite first takes a write lock on the
  realm's row in Keycloak's database, which the database holds until that request's transaction
  ends, on every node.  Two adds of one certificate at the same moment (by two users, or twice by
  one) therefore end as one add and one refusal (or one add and one "already there"), and two
  different certificates added to one user at the same moment both reach the attribute.
- The lock is not a unique constraint.  It holds where the request that waited then reads what
  the other one committed, which is the default on PostgreSQL (READ COMMITTED).  On a database
  that gives a transaction one snapshot for its whole length (MySQL and MariaDB by default) two
  adds at the same moment can still both succeed, so an IRC server must refuse a lookup that
  finds two users.  A certificate one user holds twice is listed once (under its oldest
  credential's name), and a removal through the IRC endpoint removes every copy.

The set-up tool creates `irc-manage-certfp` beside `irc-read-credentials` (and grants both to
`--service-client`), declares `x509_fingerprints` in the realm's User Profile (multivalued, view
for `user` and `admin`, edit for nobody; a declaration an earlier version made with edit for
`admin` is corrected, and the rest of the profile is left as it is), and adds
the `irc-certfp-mirror` listener.  The declaration is what lets the admin user representation show
the attribute in a realm whose unmanaged-attribute policy is off; the admin search by
`x509_fingerprints:<sha256>` finds the user either way.

## Upgrading, removing, rolling back

After the set-up the realm depends on the shim jar for everything and on the webhook jar for the
IRC features only; "The shim jar" says what was tried and what each state does.  In short:
**Keycloak must never start without the shim jar** while a realm's password policy names
`scramSha256`; the webhook jar can be taken out and put back.

**Upgrading Keycloak.**  Build both jars against the new version (`-Dkeycloak.version=<version>`
on both builds) and run the tests against it before the upgrade, and install them with the
upgrade, before the first start.  Besides Keycloak's provider interfaces the webhook jar calls
classes Keycloak does not promise to keep stable (`AuthenticationManager`, `AppAuthManager`,
`ErrorResponse`, `EventBuilder`, `KeycloakModelUtils`, `UserCache`); they can change in any
release, which is why the tests come first.  If the webhook jar does not work on the new version,
take it out and run on the shim jar until it does.  Jars built against 26.4.7 run on 26.8.2: the
integration tests pass there except those that expect HTTP 401 for a wrong password on the
password grant, which Keycloak 26.8 answers with 400 (the body is the same).  Keycloak 26.7 and
later refuse to enlist work in a transaction whose commit has begun (`IllegalStateException:
Transaction already completed`); the webhook jar enlists everything before that.

**Removing both jars.**  Undo the set-up first, while they are loaded: bind the realm's
direct-grant and browser flows back to the flows they were copied from (the built-in ones are
`direct grant` and `browser`), remove `scramSha256` from the password policy, remove
`irc-certfp-mirror` from the realm's event listeners, and disable the required action
`irc-ecdsa-enroll`.  Then remove the jars, run `kc.sh build` and restart.  The credentials of the
webhook jar's types stay in the database, unused.  Keep the shim jar for as long as a password is
still stored as `x3-md5` or `ldap-ssha` ("Loading LDAP password hashes" shows how to count them):
without it such a user cannot log in until their password is reset.

**If Keycloak has started, or failed to start, without the shim jar.**  Put it back and restart;
that is the first thing to try.  If it cannot be put back, this is the way out without it,
rehearsed on Keycloak 26.4.7 with the development database (not on PostgreSQL), before the jar
was split in two:

1. Take `scramSha256` out of the realm's policy in the database, since the admin API cannot load
   the realm: `UPDATE realm SET password_policy = NULL WHERE name = '<realm>';` when it is the
   only policy, else the stored value without that entry (entries are joined by ` and `).
   Then start Keycloak.
2. Now the admin API answers.  Bind the realm's direct-grant and browser flows back to `direct
   grant` and `browser` (Authentication, or `PUT /admin/realms/<realm>` with `directGrantFlow`
   and `browserFlow`).  Logins work from here on, except for passwords still stored as `x3-md5`
   or `ldap-ssha`.
3. Remove `irc-certfp-mirror` from the event listeners, which only stops the log errors.

In that rehearsal the jar was put back after these steps: `irc_realm_setup.py` ran again,
`scramSha256` went back into the policy, and the stored certificates, verifiers and legacy
password hashes were all still there and worked.

**Going back to the earlier webhook jar.**  The earlier version (attribute verifiers) does not
read the credentials this one writes, and this one removes the attribute verifiers as passwords
change, so going back leaves users without a SCRAM verifier until their next password change.
Undo the set-up as for a removal before swapping the webhook jar, except for the password policy.

## Development

### Requirements

- Java 17+
- Maven 3.8+
- Keycloak 26.x (for runtime testing)

### Running Tests

```bash
mvn -f shim/pom.xml install                      # the shim jar: its unit tests, and installed for the next line
mvn test                                         # the webhook jar's unit tests
python3 -m unittest tools/tests/test_*.py        # the tools' unit tests
```

Everything that needs a running Keycloak (the endpoints, the flows, the tools end to end) is
tested from the testnet repository (`tests/src/keycloak-spi/`, compose profile `spi-it`).

### Local Development

1. Start Keycloak in dev mode
2. Deploy both JARs to providers/
3. Rebuild: `kc.sh build`
4. Enable the listener in Admin Console
5. Use a tool like webhook.site or ngrok to test webhook delivery

## License

MIT License - see LICENSE file for details.
