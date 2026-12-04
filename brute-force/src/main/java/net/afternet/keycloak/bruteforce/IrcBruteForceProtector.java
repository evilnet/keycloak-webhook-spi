package net.afternet.keycloak.bruteforce;

import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.UriInfo;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import org.jboss.logging.Logger;
import org.keycloak.common.ClientConnection;
import org.keycloak.common.util.Time;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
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
 * A thin adapter: it reads and writes records and asks {@link Decision}, {@link LockoutMath} and
 * {@link SourceResolver} for every decision. One instance per Keycloak session.
 */
final class IrcBruteForceProtector implements BruteForceProtector {
    static final String RELAY_ATTRIBUTE = "irc.relay";
    static final String ADDRESS_HEADER = "X-IRC-Client-Address";
    static final String RECORD_DETAIL = "irc_bf_record";

    private static final Logger log = Logger.getLogger(IrcBruteForceProtector.class);

    private final KeycloakSession session;
    private final Settings settings;
    private final InFlight inFlight;
    private final Set<String> warnedRealms;

    IrcBruteForceProtector(KeycloakSession session, Settings settings, InFlight inFlight, Set<String> warnedRealms) {
        this.session = session;
        this.settings = settings;
        this.inFlight = inFlight;
        this.warnedRealms = warnedRealms;
    }

    // ------------------------------------------------------------------ login outcomes

    @Override
    public void failedLogin(RealmModel realm, UserModel user, ClientConnection clientConnection, UriInfo uriInfo) {
        if (!realm.isBruteForceProtected()) {
            return;
        }
        warnPermanentLockout(realm);
        Source src = source(session, clientConnection);
        long now = Time.currentTimeMillis();
        String realmId = realm.getId();
        String userId = user.getId();
        try {
            // Its own transaction, committed before this returns: a waiting attempt sees the count.
            KeycloakModelUtils.runJobInTransaction(session.getKeycloakSessionFactory(), session.getContext(),
                    s -> recordFailure(s, s.realms().getRealm(realmId), userId, src, now));
        } catch (RuntimeException e) {
            log.errorf(e, "irc-brute-force: could not record a failed login for user %s from %s", userId, src.key());
        }
    }

    private void recordFailure(KeycloakSession s, RealmModel realm, String userId, Source src, long now) {
        RecordStore store = new RecordStore(s, realm);
        UserLoginFailureModel userRecord = store.userRecord(userId);
        Index index = store.index(userId);
        if (userRecord == null || index == null) {
            // No per-user record: a first failure, or an admin cleared it, which makes every earlier
            // pair lock stale. No index: every pair record is already stale. Either way, a new generation.
            index = new Index(UUID.randomUUID().toString(), 0);
        }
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
                    Counter before = stored != null && index.generation().equals(stored.generation())
                            ? stored.counter() : Counter.NONE;
                    Counter after = LockoutMath.fail(before, realmSettings, now);
                    pairLifespan = Math.max(realmSettings.maxDeltaTimeSeconds(), secondsUntil(after.notBeforeSeconds(), now));
                    store.putPair(userId, src, after, index.generation(), lifespan(pairLifespan));
                    if (locks(before, after, now)) {
                        index = new Index(index.generation(),
                                Math.max(index.pairLockedUntilSeconds(), after.notBeforeSeconds()));
                        lockEvent(s, realm, userId, src, Kind.PAIR, after.failures(), after.notBeforeSeconds());
                    }
                }
                case POOL -> {
                    Counter before = RecordStore.pool(userRecord);
                    Counter after = LockoutMath.fail(before, realmSettings.times(settings.poolFactor()), now);
                    RecordStore.storePool(userRecord, before, after);
                    if (locks(before, after, now)) {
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
                    if (!LockoutMath.windowLocked(before, settings.sourceLimit(), window, now)
                            && LockoutMath.windowLocked(after, settings.sourceLimit(), window, now)) {
                        lockEvent(s, realm, userId, src, Kind.SOURCE, after.failures(),
                                (after.startMillis() + window * 1000L) / 1000);
                    }
                }
            }
        }
        long indexLifespan = Math.max(Math.max(realmSettings.maxDeltaTimeSeconds(),
                secondsUntil(index.pairLockedUntilSeconds(), now)), pairLifespan);
        store.putIndex(userId, index, lifespan(indexLifespan));
    }

    @Override
    public void successfulLogin(RealmModel realm, UserModel user, ClientConnection clientConnection, UriInfo uriInfo) {
        if (!realm.isBruteForceProtected()) {
            return;
        }
        Source src = source(session, clientConnection);
        if (!src.known()) {
            return;
        }
        String realmId = realm.getId();
        String userId = user.getId();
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
        }
    }

    // ------------------------------------------------------------------ checks

    @Override
    public boolean isTemporarilyDisabled(KeycloakSession session, RealmModel realm, UserModel user) {
        if (!realm.isBruteForceProtected()) {
            return false;
        }
        warnPermanentLockout(realm);
        long now = Time.currentTimeMillis();
        String userId = user.getId();
        KeycloakContext ctx = session.getContext();
        if (ctx.getAuthenticationSession() == null) {
            return lockedForAdmin(session, realm, userId, now);
        }

        Source src = source(session, null);
        Kind refused;
        try {
            RecordStore store = new RecordStore(session, realm);
            UserLoginFailureModel userRecord = store.userRecord(userId);
            // Without the per-user record an admin has cleared the user: every pair lock is stale
            // (the next failure writes a new generation).
            Index index = userRecord == null ? null : store.index(userId);
            boolean familiar = src.known() && store.familiar(userId, src);
            RecordStore.Pair pair = src.known() ? store.pair(userId, src) : null;
            boolean pairCurrent = pair != null && index != null && index.generation().equals(pair.generation());
            Window window = src.known() ? store.source(src) : null;
            refused = Decision.refusedBy(src, familiar, pair == null ? null : pair.counter(), pairCurrent,
                    RecordStore.pool(userRecord), window, settings.sourceLimit(), settings.sourceWindowSeconds(), now);
        } catch (RuntimeException e) {
            log.warnf(e, "irc-brute-force: could not read records for user %s from %s; not refusing", userId, src.key());
            return false;
        }
        if (refused != null) {
            logRefusal(ctx, userId, src, refused.name().toLowerCase(Locale.ROOT));
            return true;
        }

        String key = Records.pairKey(realm.getId(), userId, src); // an unknown source: per user
        String owner = Thread.currentThread().getName() + "#" + Thread.currentThread().getId();
        switch (inFlight.enter(key, owner)) {
            case TAKEN -> {
                session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
                    @Override
                    protected void commitImpl() {
                        inFlight.release(key, owner);
                    }

                    @Override
                    protected void rollbackImpl() {
                        inFlight.release(key, owner);
                    }
                });
                return false;
            }
            case HELD -> {
                return false;
            }
            default -> {
                logRefusal(ctx, userId, src, "in-flight");
                return true;
            }
        }
    }

    /** Outside a login (the admin console, enabling a user): the pool or any current pair lock. */
    private boolean lockedForAdmin(KeycloakSession session, RealmModel realm, String userId, long now) {
        try {
            RecordStore store = new RecordStore(session, realm);
            UserLoginFailureModel userRecord = store.userRecord(userId);
            Index index = userRecord == null ? null : store.index(userId);
            return Decision.lockedForAdmin(RecordStore.pool(userRecord), index, userRecord != null, now);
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
        // Keycloak 26.4.7's DefaultBruteForceProtector body.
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

    /** The source of the current request (spec §4.3). */
    private Source source(KeycloakSession s, ClientConnection connection) {
        KeycloakContext ctx = s.getContext();
        ClientModel client = ctx.getClient();
        boolean relay = client != null && !client.isPublicClient() && !client.isBearerOnly()
                && "true".equals(client.getAttribute(RELAY_ATTRIBUTE));
        String header = null;
        if (relay) {
            HttpHeaders headers = ctx.getRequestHeaders();
            header = headers == null ? null : headers.getHeaderString(ADDRESS_HEADER);
        }
        ClientConnection conn = connection != null ? connection : ctx.getConnection();
        String address = conn == null ? null : conn.getRemoteAddr();
        return SourceResolver.resolve(relay, header, address, settings.shared(), settings.ipv6Prefix());
    }

    private static LockSettings lockSettings(RealmModel realm) {
        return new LockSettings(realm.getFailureFactor(), realm.getWaitIncrementSeconds(),
                realm.getMaxFailureWaitSeconds(), realm.getQuickLoginCheckMilliSeconds(),
                realm.getMinimumQuickLoginWaitSeconds(), realm.getMaxDeltaTimeSeconds(),
                RealmRepresentation.BruteForceStrategy.MULTIPLE.equals(realm.getBruteForceStrategy()));
    }

    /** A failure that started (or extended) a lock. */
    private static boolean locks(Counter before, Counter after, long now) {
        return after.lockedAt(now) && after.notBeforeSeconds() != before.notBeforeSeconds();
    }

    private static long secondsUntil(long epochSeconds, long nowMillis) {
        return Math.max(0, epochSeconds - nowMillis / 1000);
    }

    /** Store lifespans are at least a second (0 would not keep the record at all). */
    private static long lifespan(long seconds) {
        return Math.max(1, seconds);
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
        if (realm.isPermanentLockout() && warnedRealms.add(realm.getId())) {
            log.warnf("irc-brute-force: realm %s has Permanent Lockout on; this provider never disables a user "
                    + "and applies its temporary lockout rules only", realm.getName());
        }
    }
}
