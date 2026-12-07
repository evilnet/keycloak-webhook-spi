package io.github.evilnet.keycloak.bruteforce;

import java.util.Map;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserLoginFailureModel;
import org.keycloak.models.UserLoginFailureProvider;

/**
 * Where the records live, for one session and realm. Pair, familiar, source and index records are
 * in Keycloak's {@link SingleUseObjectProvider} under {@link Records}' keys; the pool is Keycloak's
 * own per-user record ({@link UserLoginFailureProvider}), so the console shows and clears it. A
 * malformed stored value reads as absent.
 */
final class RecordStore {
    /** A pair counter and the generation it was written under. */
    record Pair(Counter counter, String generation) {
    }

    private final SingleUseObjectProvider objects;
    private final UserLoginFailureProvider failures;
    private final RealmModel realm;

    RecordStore(KeycloakSession session, RealmModel realm) {
        this.objects = session.singleUseObjects();
        this.failures = session.loginFailures();
        this.realm = realm;
    }

    Pair pair(String userId, Source s) {
        Map<String, String> m = objects.get(Records.pairKey(realm.getId(), userId, s));
        Counter c = Records.counter(m);
        return c == null ? null : new Pair(c, Records.generation(m));
    }

    void putPair(String userId, Source s, Counter c, String generation, long lifespanSeconds) {
        objects.put(Records.pairKey(realm.getId(), userId, s), lifespanSeconds, Records.encode(c, generation));
    }

    void removePair(String userId, Source s) {
        objects.remove(Records.pairKey(realm.getId(), userId, s));
    }

    boolean familiar(String userId, Source s) {
        return objects.contains(Records.familiarKey(realm.getId(), userId, s));
    }

    void putFamiliar(String userId, Source s, long lifespanSeconds) {
        objects.put(Records.familiarKey(realm.getId(), userId, s), lifespanSeconds, Map.of());
    }

    Window source(Source s) {
        return Records.window(objects.get(Records.sourceKey(realm.getId(), s)));
    }

    void putSource(Source s, Window w, long lifespanSeconds) {
        objects.put(Records.sourceKey(realm.getId(), s), lifespanSeconds, Records.encode(w));
    }

    Index index(String userId) {
        return Records.index(objects.get(Records.indexKey(realm.getId(), userId)));
    }

    void putIndex(String userId, Index i, long lifespanSeconds) {
        objects.put(Records.indexKey(realm.getId(), userId), lifespanSeconds, Records.encode(i));
    }

    /** Keycloak's per-user record; {@code null} when there is none (never failed, or an admin cleared it). */
    UserLoginFailureModel userRecord(String userId) {
        return failures.getUserLoginFailure(realm, userId);
    }

    UserLoginFailureModel addUserRecord(String userId) {
        return failures.addUserLoginFailure(realm, userId);
    }

    /** The pool counter (see {@link Rules#poolCounter}); {@code null} for no record. */
    static Counter pool(UserLoginFailureModel m, Index index) {
        return m == null ? null : Rules.poolCounter(m.getNumFailures(), m.getFailedLoginNotBefore(), index);
    }

    /**
     * Writes {@code after}, which {@link LockoutMath#fail} computed from {@code before}, into the
     * per-user record: the count and the lock end. Its {@code lastFailure} is the caller's (every
     * failure sets it, last); the pool's own clock is in the index.
     */
    static void storePool(UserLoginFailureModel m, Counter before, Counter after) {
        if (Rules.poolResets(before, after)) {
            // Failure Reset Time passed: the count starts again (Keycloak's own clearFailures()).
            String ip = m.getLastIPFailure();
            m.clearFailures();
            m.setLastIPFailure(ip);
        }
        m.incrementFailures();
        if (after.notBeforeSeconds() != m.getFailedLoginNotBefore()) {
            m.setFailedLoginNotBefore((int) Math.min(Integer.MAX_VALUE, after.notBeforeSeconds()));
        }
    }
}
