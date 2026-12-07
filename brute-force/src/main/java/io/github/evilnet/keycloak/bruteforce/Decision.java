package io.github.evilnet.keycloak.bruteforce;

import java.util.EnumSet;

/** Which records a failed login counts on, and whether a login is refused. */
public final class Decision {
    private Decision() {
    }

    public static EnumSet<Kind> countsOn(Source s, boolean familiar) {
        if (!s.known()) {
            return EnumSet.of(Kind.POOL);
        }
        return familiar ? EnumSet.of(Kind.PAIR) : EnumSet.of(Kind.PAIR, Kind.POOL, Kind.SOURCE);
    }

    /** The first record that refuses this login, or {@code null}; a null record is none. */
    public static Kind refusedBy(Source s, boolean familiar, Counter pair, boolean pairCurrent,
            Counter pool, Window source, int sourceLimit, long sourceWindowSeconds, long nowMillis) {
        if (s.known() && pair != null && pairCurrent && pair.lockedAt(nowMillis)) {
            return Kind.PAIR;
        }
        if (familiar && s.known()) {
            return null;
        }
        if (pool != null && pool.lockedAt(nowMillis)) {
            return Kind.POOL;
        }
        if (s.known() && source != null
                && LockoutMath.windowLocked(source, sourceLimit, sourceWindowSeconds, nowMillis)) {
            return Kind.SOURCE;
        }
        return null;
    }

    /** Outside a login: pool locked, or a pair lock still running; only while the user record exists. */
    public static boolean lockedForAdmin(Counter pool, Index index, boolean userRecordExists,
            long nowMillis) {
        if (!userRecordExists) {
            return false;
        }
        return (pool != null && pool.lockedAt(nowMillis))
                || (index != null && nowMillis / 1000 < index.pairLockedUntilSeconds());
    }
}
