# Keycloak Webhook Event Listener SPI

A reusable Keycloak extension that sends admin and user events to configurable webhook endpoints.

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
mvn -f shim/pom.xml clean install      # the shim jar first (see "The shim jar"); the webhook jar compiles against it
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
additionally carry the user's `username` at the root and, when the realm's
password policy stores them, the SCRAM-SHA-256 verifier attributes.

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

`shim/` builds a second, small jar, `keycloak-irc-shim`.  It holds the providers a realm's stored
data depends on, so that they stay loaded while the larger jar is being updated or is taken out:
without the provider that a stored value names, Keycloak cannot use that value.  It uses only
Keycloak's provider interfaces (nothing from `keycloak-services`); the ones it uses have gained
methods between Keycloak 15 and 26.8 but lost or changed none.

It holds:

- **the `scramSha256` password policy.**  Keycloak parses a realm's password policy whenever it
  loads the realm.  With `scramSha256` in the policy and no jar providing it, Keycloak 26.4
  answers every request to that realm with 500, the admin API for the realm included, and
  Keycloak 26.8 does not start at all (`Password policy not found`).  The policy here never
  refuses a password.  It hands each password set to the webhook jar, which makes the SCRAM
  verifier; when the webhook jar is not loaded, or fails, it logs a warning and does nothing;
- **the two legacy password hash providers** below.  Without them a password stored as `x3-md5`
  or `ldap-ssha` is refused as wrong.

So the shim jar must always be installed.  The webhook jar may be taken out and put back: the
realm keeps working meanwhile, and a password set in that time has no SCRAM verifier until it is
set again.  Both states were tried on Keycloak 26.4.7 and 26.8.2.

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

**In the window:** back up Keycloak's database, block password
changes (IRC services and Keycloak), take the final LDIF export, run `--record-links` once more
if users were added since, unlink the users from the LDAP
provider (Keycloak's "Unlink users": the accounts and their ids stay, their LDAP passwords go) and
remove the provider, then run the tool with `--links` as a dry run (the entries now show as
`would-load`) and with `--apply`.  Until the load finishes, password logins fail.  After it, the
original passwords log in.  Loading a hash makes no SCRAM verifier, and neither does the login
that re-hashes it: the `scramSha256` policy makes one only when a password is set through
Keycloak.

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
new password is refused and the old one still logs in; and a later run reports
`already-has-password`, so it cannot refresh the hash.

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
variable named by `--admin-pass-env`, never the command line.  The tool refuses a plain `http://`
URL unless it points at this machine (`localhost`, a loopback address), because the admin password
and token would cross the network in clear; `--allow-http` overrides that.  It never follows a
redirect.  The tool logs in again during a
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
FROM quay.io/keycloak/keycloak:26.0.0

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
    image: quay.io/keycloak/keycloak:26.0.0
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

## Development

### Requirements

- Java 17+
- Maven 3.8+
- Keycloak 26.x (for runtime testing)

### Running Tests

```bash
mvn -f shim/pom.xml install                 # the shim jar: its tests, and installed for the next line
mvn test                                    # the webhook jar
python3 -m unittest tools/tests/test_*.py   # the tools
```

### Local Development

1. Start Keycloak in dev mode
2. Deploy the JAR to providers/
3. Rebuild: `kc.sh build`
4. Enable the listener in Admin Console
5. Use a tool like webhook.site or ngrok to test webhook delivery

## License

MIT License - see LICENSE file for details.
