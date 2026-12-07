package io.github.evilnet.keycloak.bruteforce;

import java.util.List;
import java.util.function.Supplier;

/** The provider's bookkeeping rules on plain values: generations, locks, lifespans, guard keys. */
public final class Rules {
    private Rules() {
    }

    /**
     * The index a failure is recorded under. Without the per-user record (a first failure, or an
     * admin cleared the user, which makes every earlier pair lock stale) or without an index (every
     * pair record is stale already), a new generation with no lock and no pool clock.
     */
    public static Index indexForFailure(Index stored, boolean userRecordExists, Supplier<String> newGeneration) {
        if (stored != null && userRecordExists) {
            return stored;
        }
        return new Index(newGeneration.get(), 0, 0);
    }

    /** A pair record counts only under the index's generation; otherwise it is none. */
    public static Counter currentPair(Counter stored, String storedGeneration, Index index) {
        if (stored == null || index == null || !index.generation().equals(storedGeneration)) {
            return Counter.NONE;
        }
        return stored;
    }

    /** Whether this failure started or extended a lock. */
    public static boolean locks(Counter before, Counter after, long nowMillis) {
        return after.lockedAt(nowMillis) && after.notBeforeSeconds() != before.notBeforeSeconds();
    }

    /** Whether this failure took the source window over its limit. */
    public static boolean windowLocks(Window before, Window after, int limit, long windowSeconds, long nowMillis) {
        return !LockoutMath.windowLocked(before, limit, windowSeconds, nowMillis)
                && LockoutMath.windowLocked(after, limit, windowSeconds, nowMillis);
    }

    /** A pair lives for the realm's Failure Reset Time or until its lock ends, whichever is later. */
    public static long pairLifespan(LockSettings realm, Counter after, long nowMillis) {
        return atLeastOne(Math.max(realm.maxDeltaTimeSeconds(), secondsUntil(after.notBeforeSeconds(), nowMillis)));
    }

    /** The index after a pair failure: its latest lock end rises with a pair lock, never falls. */
    public static Index raise(Index index, Counter pairAfter, long nowMillis) {
        if (!pairAfter.lockedAt(nowMillis) || pairAfter.notBeforeSeconds() <= index.pairLockedUntilSeconds()) {
            return index;
        }
        return new Index(index.generation(), pairAfter.notBeforeSeconds(), index.poolLastFailureMillis());
    }

    /** The index after a pool failure: the pool's clock is that failure's time. */
    public static Index afterPoolFailure(Index index, Counter poolAfter) {
        return new Index(index.generation(), index.pairLockedUntilSeconds(), poolAfter.lastFailureMillis());
    }

    /**
     * The pool counter: its count and lock end from Keycloak's per-user record, its last failure
     * from the index ({@code 0} without one), never the per-user record's {@code lastFailure}, which
     * every failure sets. The clock matters only to {@link LockoutMath#fail}; a lock check needs none.
     */
    public static Counter poolCounter(int failures, long notBeforeSeconds, Index index) {
        return new Counter(failures, index == null ? 0 : index.poolLastFailureMillis(), notBeforeSeconds);
    }

    /**
     * The index lives for the Failure Reset Time, until its latest lock ends, and never shorter than
     * the pair just written ({@code 0} when none was): so it outlives every pair written under it.
     */
    public static long indexLifespan(LockSettings realm, Index index, long pairLifespan, long nowMillis) {
        return atLeastOne(Math.max(Math.max(realm.maxDeltaTimeSeconds(),
                secondsUntil(index.pairLockedUntilSeconds(), nowMillis)), pairLifespan));
    }

    /** Whether the pool count started again (Failure Reset Time passed) rather than going up by one. */
    public static boolean poolResets(Counter before, Counter after) {
        return after.failures() != before.failures() + 1;
    }

    /**
     * The same-moment guard's slots for an attempt (spec §4.6), each taken without waiting; if any
     * is busy the attempt is refused and gives back what it took.
     * <ul>
     * <li>A familiar source: its own (user, source) slot, so the owner's places log in in parallel.
     * <li>An unfamiliar known source: the user's pool slot, so parallel attempts cannot all pass the
     * pool check before any is counted; and the source's slot (realm + source, across users), so
     * parallel first-time attempts from one address cannot all pass the source check. No source
     * slot while the source limit is off ({@code sourceLimit} 0).
     * <li>An unknown source: the user's pool slot (it has no source record).
     * </ul>
     */
    public static List<String> slotKeys(String realmId, String userId, Source source, boolean familiar,
            int sourceLimit) {
        if (source.known() && familiar) {
            return List.of(Records.pairKey(realmId, userId, source));
        }
        String pool = Records.pairKey(realmId, userId, Source.UNKNOWN);
        if (source.known() && sourceLimit > 0) {
            return List.of(pool, Records.sourceKey(realmId, source));
        }
        return List.of(pool);
    }

    /**
     * Outside a login (no authentication session). The admin REST API sees the pool and any
     * running pair lock (the console's lock status and unlock); any other caller, such as token
     * exchange, sees the pool only, so a stranger's pair lock never refuses the user there.
     */
    public static boolean lockedOutsideLogin(boolean adminRequest, Counter pool, Index index,
            boolean userRecordExists, long nowMillis) {
        if (adminRequest) {
            return Decision.lockedForAdmin(pool, index, userRecordExists, nowMillis);
        }
        return pool != null && pool.lockedAt(nowMillis);
    }

    private static long secondsUntil(long epochSeconds, long nowMillis) {
        return Math.max(0, epochSeconds - nowMillis / 1000);
    }

    private static long atLeastOne(long seconds) {
        return Math.max(1, seconds);
    }
}
