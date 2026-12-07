package io.github.evilnet.keycloak.bruteforce;

import jakarta.enterprise.context.ContextNotActiveException;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.UriInfo;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.locks.Lock;
import org.jboss.logging.Logger;
import org.keycloak.common.ClientConnection;
import org.keycloak.common.util.Time;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserLoginFailureModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.services.managers.BruteForceProtector;

/**
 * Keycloak's brute-force protector, counting failed logins by where they came from (spec §4).
 * A thin adapter: it reads and writes records and asks {@link Decision}, {@link Rules},
 * {@link LockoutMath}, {@link RelayRequest} and {@link SourceResolver} for every decision. One
 * instance per Keycloak session; {@link Node} is what all sessions on this node share.
 */
final class IrcBruteForceProtector implements BruteForceProtector {
    static final String RELAY_ATTRIBUTE = "irc.relay";
    static final String ADDRESS_HEADER = "X-IRC-Client-Address";
    static final String RECORD_DETAIL = "irc_bf_record";

    /**
     * Node-wide state. {@code userLocks} (by realm and user) and {@code sourceLocks} (by realm and
     * source) serialise each record's read-modify-write on this node; always user first, then source.
     * {@code warnedRealms} remembers which once-per-realm warnings have been logged (keyed by the
     * realm's id for Permanent Lockout, {@code second-factor/} and the id for the second-factor limit).
     * {@code ignoredHeaders} remembers which clients' ignored address headers have been logged at
     * debug level, {@code unmarkedRelays} which clients the warning about an unmarked relay has been
     * logged for (both keyed by the realm's id and the client id). Two sets, so debug lines never use
     * up the warning's room.
     */
    record Node(Settings settings, SlotLocks slots, long slotWaitMillis, KeyLocks userLocks, KeyLocks sourceLocks,
            Set<String> warnedRealms, LogOnce ignoredHeaders, LogOnce unmarkedRelays) {
    }

    private static final Logger log = Logger.getLogger(IrcBruteForceProtector.class);

    private final KeycloakSession session;
    private final Node node;
    private final Settings settings;
    /** The slots this request holds, and whether their release at the end of the request is arranged. */
    private final List<SlotLocks.Held> held = new ArrayList<>();
    private final Set<String> heldKeys = new HashSet<>();
    private boolean releaseEnlisted;

    IrcBruteForceProtector(KeycloakSession session, Node node) {
        this.session = session;
        this.node = node;
        this.settings = node.settings();
    }

    // ------------------------------------------------------------------ login outcomes

    /**
     * {@code authenticationCategories}: the credential types the attempt used, or {@code null} when
     * Keycloak does not say. A failure that names only types Keycloak does not count is ignored.
     */
    @Override
    public void failedLogin(RealmModel realm, UserModel user, ClientConnection clientConnection, UriInfo uriInfo,
            Set<String> authenticationCategories) {
        if (!realm.isBruteForceProtected()) {
            return;
        }
        if (!Categories.countsFailure(authenticationCategories)) {
            return;
        }
        warnPermanentLockout(realm);
        warnSecondFactorLimit(realm);
        Source src = source(session, realm, clientConnection);
        long now = Time.currentTimeMillis();
        String realmId = realm.getId();
        String userId = user.getId();
        Lock userLock = node.userLocks().of(Records.indexKey(realmId, userId));
        Lock sourceLock = src.known() && settings.sourceLimit() > 0
                ? node.sourceLocks().of(Records.sourceKey(realmId, src)) : null;
        userLock.lock();
        try {
            if (sourceLock != null) {
                sourceLock.lock();
            }
            try {
                // Its own transaction, committed before this returns and before the locks are
                // released: the next holder, and a waiting attempt, see the count.
                KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), session.getContext(),
                        s -> recordFailure(s, s.realms().getRealm(realmId), userId, src, now));
            } finally {
                if (sourceLock != null) {
                    sourceLock.unlock();
                }
            }
        } catch (RuntimeException e) {
            log.errorf(e, "irc-brute-force: could not record a failed login for user %s from %s", userId, src.key());
        } finally {
            userLock.unlock();
        }
    }

    private void recordFailure(KeycloakSession s, RealmModel realm, String userId, Source src, long now) {
        RecordStore store = new RecordStore(s, realm);
        UserLoginFailureModel userRecord = store.userRecord(userId);
        Index index = Rules.indexForFailure(store.index(userId), userRecord != null,
                () -> UUID.randomUUID().toString());
        if (userRecord == null) {
            userRecord = store.addUserRecord(userId);
        }
        userRecord.setLastIPFailure(src.key());

        LockSettings realmSettings = lockSettings(realm);
        boolean familiar = src.known() && store.familiar(userId, src);
        long pairLifespan = 0;
        for (Kind kind : Decision.countsOn(src, familiar)) {
            switch (kind) {
                case PAIR -> {
                    RecordStore.Pair stored = store.pair(userId, src);
                    Counter before = stored == null ? Counter.NONE
                            : Rules.currentPair(stored.counter(), stored.generation(), index);
                    Counter after = LockoutMath.fail(before, realmSettings, now);
                    pairLifespan = Rules.pairLifespan(realmSettings, after, now);
                    store.putPair(userId, src, after, index.generation(), pairLifespan);
                    index = Rules.raise(index, after, now);
                    if (Rules.locks(before, after, now)) {
                        lockEvent(s, realm, userId, src, Kind.PAIR, after.failures(), after.notBeforeSeconds());
                    }
                }
                case POOL -> {
                    Counter before = RecordStore.pool(userRecord, index);
                    Counter after = LockoutMath.fail(before, realmSettings.pool(settings.poolFactor()), now);
                    RecordStore.storePool(userRecord, before, after);
                    index = Rules.afterPoolFailure(index, after);
                    if (Rules.locks(before, after, now)) {
                        lockEvent(s, realm, userId, src, Kind.POOL, after.failures(), after.notBeforeSeconds());
                    }
                }
                case SOURCE -> {
                    if (settings.sourceLimit() == 0) {
                        break; // off
                    }
                    Window before = store.source(src);
                    if (before == null) {
                        before = new Window(0, 0);
                    }
                    long window = settings.sourceWindowSeconds();
                    Window after = LockoutMath.failWindow(before, window, now);
                    store.putSource(src, after, window);
                    if (Rules.windowLocks(before, after, settings.sourceLimit(), window, now)) {
                        lockEvent(s, realm, userId, src, Kind.SOURCE, after.failures(),
                                (after.startMillis() + window * 1000L) / 1000);
                    }
                }
            }
        }
        // Last, after any clearFailures(): Keycloak 26.8 keeps the per-user record for the Failure
        // Reset Time after its lastFailure, so every failure, from any source, keeps it alive (the
        // record outlives every current pair count, and its absence still means an admin cleared it).
        userRecord.setLastFailure(now);
        store.putIndex(userId, index, Rules.indexLifespan(realmSettings, index, pairLifespan, now));
    }

    /** A success is acted on only when Keycloak names a counted credential type among those used. */
    @Override
    public void successfulLogin(RealmModel realm, UserModel user, ClientConnection clientConnection, UriInfo uriInfo,
            Set<String> authenticationCategories) {
        if (!realm.isBruteForceProtected()) {
            return;
        }
        if (!Categories.countsSuccess(authenticationCategories)) {
            return;
        }
        Source src = source(session, realm, clientConnection);
        if (!src.known()) {
            return;
        }
        String realmId = realm.getId();
        String userId = user.getId();
        Lock userLock = node.userLocks().of(Records.indexKey(realmId, userId));
        userLock.lock();
        try {
            KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), session.getContext(), s -> {
                RecordStore store = new RecordStore(s, s.realms().getRealm(realmId));
                // Pool and source records stay: the owner's success forgives no stranger.
                store.removePair(userId, src);
                if (settings.familiarTtlSeconds() > 0) {
                    store.putFamiliar(userId, src, settings.familiarTtlSeconds());
                }
            });
        } catch (RuntimeException e) {
            log.errorf(e, "irc-brute-force: could not record a successful login for user %s from %s", userId, src.key());
        } finally {
            userLock.unlock();
        }
    }

    // ------------------------------------------------------------------ checks (lock-free: reads only)

    @Override
    public boolean isTemporarilyDisabled(KeycloakSession session, RealmModel realm, UserModel user) {
        if (!realm.isBruteForceProtected()) {
            return false;
        }
        warnPermanentLockout(realm);
        warnSecondFactorLimit(realm);
        long now = Time.currentTimeMillis();
        String userId = user.getId();
        KeycloakContext ctx = session.getContext();
        if (ctx.getAuthenticationSession() == null) {
            return lockedOutsideLogin(session, realm, userId, now);
        }

        Source src = source(session, realm, null);
        RecordStore store = new RecordStore(session, realm);
        boolean familiar;
        try {
            familiar = src.known() && store.familiar(userId, src);
        } catch (RuntimeException e) {
            log.warnf(e, "irc-brute-force: could not read records for user %s from %s; not refusing", userId, src.key());
            return false;
        }

        // The slots first, then the records: whoever held them has committed its count by now.
        // A slot this request already holds (an earlier check) is not taken again.
        List<String> keys = Rules.slotKeys(realm.getId(), userId, src, familiar, settings.sourceLimit());
        List<String> missing = keys.stream().filter(key -> !heldKeys.contains(key)).toList();
        SlotLocks.Held taken = null;
        if (!missing.isEmpty()) {
            taken = node.slots().acquire(missing, node.slotWaitMillis());
            if (taken == null) {
                logRefusal(ctx, userId, src, "in-flight"); // waited its turn in vain: nothing counted, nothing held
                return true;
            }
            if (!holdUntilTheRequestEnds(taken, userId, src)) {
                taken = null;   // could not be held: read the records without it
            }
        }

        Kind refused;
        try {
            UserLoginFailureModel userRecord = store.userRecord(userId);
            // Without the per-user record an admin has cleared the user: every pair lock is stale
            // (the next failure writes a new generation).
            Index index = userRecord == null ? null : store.index(userId);
            RecordStore.Pair stored = src.known() ? store.pair(userId, src) : null;
            Counter pair = stored == null ? null : Rules.currentPair(stored.counter(), stored.generation(), index);
            Window window = src.known() ? store.source(src) : null;
            refused = Decision.refusedBy(src, familiar, pair, true, RecordStore.pool(userRecord, index), window,
                    settings.sourceLimit(), settings.sourceWindowSeconds(), now);
        } catch (RuntimeException e) {
            log.warnf(e, "irc-brute-force: could not read records for user %s from %s; not refusing", userId, src.key());
            return false;
        }
        if (refused != null) {
            // On the password grant and the browser flow a refused attempt records no failure
            // (Keycloak answers it without a password check), so it holds no slot: the next attempt
            // need not wait for this request to end. Not so on the X.509 direct grant: its
            // authenticator reports a refused attempt as a failure, and that failure is counted.
            // Only what this check took: a slot an earlier check of this request took is still needed.
            if (taken != null) {
                heldKeys.removeAll(taken.keys());
                held.remove(taken);
                node.slots().release(taken);
            }
            logRefusal(ctx, userId, src, refused.name().toLowerCase(Locale.ROOT));
            return true;
        }
        return false;
    }

    /**
     * Keeps the slots until the request's transaction ends, whichever way. False, with the slots given
     * back, when they cannot be kept: Keycloak refuses to enlist once a commit has begun, and a slot
     * that nothing would release would block the account's next logins.
     */
    private boolean holdUntilTheRequestEnds(SlotLocks.Held taken, String userId, Source src) {
        try {
            if (!releaseEnlisted) {
                session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
                    @Override
                    protected void commitImpl() {
                        releaseSlots();
                    }

                    @Override
                    protected void rollbackImpl() {
                        releaseSlots();
                    }
                });
                releaseEnlisted = true;
            }
            held.add(taken);
            heldKeys.addAll(taken.keys());
            return true;
        } catch (RuntimeException | Error e) {
            node.slots().release(taken);
            log.warnf("irc-brute-force: could not hold the login slot for user %s from %s (%s); checking without it",
                    userId, src.key(), e.getClass().getName());
            if (e instanceof Error && !(e instanceof LinkageError)) {
                throw (Error) e;
            }
            return false;
        }
    }

    private void releaseSlots() {
        for (SlotLocks.Held h : held) {
            node.slots().release(h);
        }
        held.clear();
        heldKeys.clear();
    }

    /** No authentication session: the admin REST API sees pair locks too; anyone else the pool only. */
    private boolean lockedOutsideLogin(KeycloakSession session, RealmModel realm, String userId, long now) {
        try {
            RecordStore store = new RecordStore(session, realm);
            UserLoginFailureModel userRecord = store.userRecord(userId);
            boolean admin = RelayRequest.adminRequest(requestPath(session.getContext()));
            Index index = admin && userRecord != null ? store.index(userId) : null;
            return Rules.lockedOutsideLogin(admin, RecordStore.pool(userRecord, index), index, userRecord != null, now);
        } catch (RuntimeException e) {
            log.warnf(e, "irc-brute-force: could not read records for user %s; not reporting a lock", userId);
            return false;
        }
    }

    @Override
    public boolean isPermanentlyLockedOut(KeycloakSession session, RealmModel realm, UserModel user) {
        if (!realm.isBruteForceProtected()) {
            return false;
        }
        // Only a user Keycloak's own protector disabled before this one was installed.
        return !user.isEnabled()
                && DISABLED_BY_PERMANENT_LOCKOUT.equals(user.getFirstAttribute(UserModel.DISABLED_REASON));
    }

    @Override
    public void cleanUpPermanentLockout(KeycloakSession session, RealmModel realm, UserModel user) {
        if (!realm.isBruteForceProtected()) {
            return;
        }
        // Keycloak 26.8.2's DefaultBruteForceProtector body (unchanged since 26.4.7).
        if (DISABLED_BY_PERMANENT_LOCKOUT.equals(user.getFirstAttribute(UserModel.DISABLED_REASON))
                || isPermanentlyLockedOut(session, realm, user)) {
            user.removeAttribute(UserModel.DISABLED_REASON);
            if (!isTemporarilyDisabled(session, realm, user)) {
                session.loginFailures().removeUserLoginFailure(realm, user.getId());
            }
        }
    }

    @Override
    public void close() {
    }

    // ------------------------------------------------------------------ helpers

    /**
     * The source of the current request (spec §4.3). The header counts only from a relay that
     * authenticated in this request (see {@link RelayRequest#authenticatedRelay}). With no HTTP
     * request (a call from outside one), there is no path, no header and no connection address:
     * the source is unknown.
     */
    Source source(KeycloakSession s, RealmModel realm, ClientConnection connection) {
        KeycloakContext ctx = s.getContext();
        ClientModel client = ctx.getClient();
        String path = requestPath(ctx);
        HttpHeaders headers = requestHeaders(ctx);
        String header = headers == null ? null : headers.getHeaderString(ADDRESS_HEADER);
        boolean relay = client != null && RelayRequest.authenticatedRelay(path, realm.getName(),
                () -> grantType(ctx), client.isPublicClient(), client.isBearerOnly(),
                client.getAttribute(RELAY_ATTRIBUTE));
        if (!relay && header != null) {
            logIgnoredHeader(realm, client, path, ctx);
            header = null;
        }
        ClientConnection conn = connection != null ? connection : ctx.getConnection();
        String address = conn == null ? null : conn.getRemoteAddr();
        return SourceResolver.resolve(relay, header, address, settings.shared(), settings.ipv6Prefix());
    }

    /**
     * A non-relay request (or a relay's request that did not authenticate it) carried the address
     * header: it is ignored. Logged once per client, by client id only: the header's value is the
     * sender's own text. A confidential client that authenticated on the password grant but is not
     * marked is most likely a relay someone forgot to mark, so that one is a warning; anything else
     * (a public client, the browser flow, another grant) is logged at debug level.
     */
    private void logIgnoredHeader(RealmModel realm, ClientModel client, String path, KeycloakContext ctx) {
        if (client != null && RelayRequest.unmarkedRelay(path, realm.getName(), () -> grantType(ctx),
                client.isPublicClient(), client.isBearerOnly(), client.getAttribute(RELAY_ATTRIBUTE))) {
            if (node.unmarkedRelays().first(realm.getId() + "/" + client.getClientId())) {
                log.warnf("irc-brute-force: client %s in realm %s sent the %s header on a password grant but is not "
                        + "marked as a relay: the header is ignored and every login it sends is counted under the "
                        + "connection's address (the relay's own). If it is a relay, set the client attribute "
                        + "%s=true (logged once per client)", client.getClientId(), realm.getName(), ADDRESS_HEADER,
                        RELAY_ATTRIBUTE);
            }
            return;
        }
        if (!log.isDebugEnabled()) {
            return;
        }
        String clientId = client == null ? "-" : client.getClientId();
        if (node.ignoredHeaders().first(realm.getId() + "/" + clientId)) {
            log.debugf("irc-brute-force: ignored the %s header from client %s in realm %s: not a relay that "
                    + "authenticated in this request (logged once per client)", ADDRESS_HEADER, clientId, realm.getName());
        }
    }

    /** The HTTP request, or {@code null} when there is none (Keycloak's context throws then). */
    private static HttpRequest request(KeycloakContext ctx) {
        try {
            return ctx.getHttpRequest();
        } catch (ContextNotActiveException e) {
            return null;
        }
    }

    /** The request's headers, or {@code null} when there is no request. */
    private static HttpHeaders requestHeaders(KeycloakContext ctx) {
        HttpRequest request = request(ctx);
        return request == null ? null : request.getHttpHeaders();
    }

    /** The request path relative to Keycloak's base URI, or {@code null} when there is no request. */
    private static String requestPath(KeycloakContext ctx) {
        try {
            return ctx.getUri().getPath();
        } catch (ContextNotActiveException e) {
            return null;
        }
    }

    private static String grantType(KeycloakContext ctx) {
        HttpRequest request = request(ctx);
        MultivaluedMap<String, String> form = request == null ? null : request.getDecodedFormParameters();
        return form == null ? null : form.getFirst("grant_type");
    }

    private static LockSettings lockSettings(RealmModel realm) {
        return new LockSettings(realm.getFailureFactor(), realm.getWaitIncrementSeconds(),
                realm.getMaxFailureWaitSeconds(), realm.getQuickLoginCheckMilliSeconds(),
                realm.getMinimumQuickLoginWaitSeconds(), realm.getMaxDeltaTimeSeconds(),
                RealmRepresentation.BruteForceStrategy.MULTIPLE.equals(realm.getBruteForceStrategy()));
    }

    private void lockEvent(KeycloakSession s, RealmModel realm, String userId, Source src, Kind kind, int failures,
            long notBeforeSeconds) {
        new EventBuilder(realm, s)
                .event(EventType.USER_DISABLED_BY_TEMPORARY_LOCKOUT)
                .ipAddress(src.key())
                .user(userId)
                .detail(Details.REASON, "brute_force_attack detected")
                .detail(Details.NUM_FAILURES, String.valueOf(failures))
                .detail(Details.NOT_BEFORE,
                        LocalDateTime.ofInstant(Instant.ofEpochSecond(notBeforeSeconds), ZoneId.systemDefault()).toString())
                .detail(RECORD_DETAIL, kind.name().toLowerCase(Locale.ROOT))
                .success();
    }

    private void logRefusal(KeycloakContext ctx, String userId, Source src, String record) {
        ClientModel client = ctx.getClient();
        log.infof("irc-brute-force: refused user=%s source=%s record=%s client=%s", userId, src.key(), record,
                client == null ? "-" : client.getClientId());
    }

    private void warnPermanentLockout(RealmModel realm) {
        if (realm.isPermanentLockout() && node.warnedRealms().add(realm.getId())) {
            log.warnf("irc-brute-force: realm %s has Permanent Lockout on; this provider never disables a user "
                    + "and applies its temporary lockout rules only", realm.getName());
        }
    }

    /**
     * Keycloak's only use of the second-factor limit is a permanent lockout, which this provider never
     * applies (spec §4.5): it keeps no second-factor count, and a failed code counts as any failure.
     */
    private void warnSecondFactorLimit(RealmModel realm) {
        if (realm.getMaxSecondaryAuthFailures() > 0 && node.warnedRealms().add("second-factor/" + realm.getId())) {
            log.warnf("irc-brute-force: realm %s has a second-factor failure limit; this provider never disables "
                    + "a user and applies its temporary lockout rules only", realm.getName());
        }
    }
}
