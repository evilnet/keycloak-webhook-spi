package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.List;
import org.junit.jupiter.api.Test;

class RulesTest {
    static final long NOW = 1_000_000_000_000L;
    static final long NOW_S = NOW / 1000;
    static final LockSettings REALM = new LockSettings(3, 60, 900, 1, 60, 43200, true);
    static final Source A = new Source(true, "203.0.113.7");
    static final Source B = new Source(true, "203.0.113.8");

    // ---- generation

    @Test
    void keepsTheIndexWhenRecordAndIndexExist() {
        Index i = new Index("g1", NOW_S + 60, 0);
        assertSame(i, Rules.indexForFailure(i, true, () -> "new"));
    }

    @Test
    void newGenerationWhenTheUserRecordIsMissing() {
        // an admin cleared the user: every earlier pair lock goes stale, and the latest lock end too
        assertEquals(new Index("new", 0, 0), Rules.indexForFailure(new Index("g1", NOW_S + 60, 0), false, () -> "new"));
    }

    @Test
    void newGenerationWhenTheIndexIsMissing() {
        assertEquals(new Index("new", 0, 0), Rules.indexForFailure(null, true, () -> "new"));
        assertEquals(new Index("new", 0, 0), Rules.indexForFailure(null, false, () -> "new"));
    }

    @Test
    void pairUnderAnotherGenerationCountsAsNone() {
        Counter c = new Counter(2, NOW - 1000, 0);
        Index i = new Index("g1", 0, 0);
        assertEquals(c, Rules.currentPair(c, "g1", i));
        assertEquals(Counter.NONE, Rules.currentPair(c, "g0", i));
        assertEquals(Counter.NONE, Rules.currentPair(c, null, i));
        assertEquals(Counter.NONE, Rules.currentPair(null, "g1", i));
        assertEquals(Counter.NONE, Rules.currentPair(c, "g1", null));
    }

    // ---- did this failure lock the record

    @Test
    void locksOnlyWhenANewLockStarts() {
        Counter before = new Counter(2, NOW - 1000, 0);
        Counter locked = new Counter(3, NOW, NOW_S + 60);
        assertTrue(Rules.locks(before, locked, NOW));
        assertFalse(Rules.locks(before, new Counter(3, NOW, 0), NOW)); // no wait
        assertFalse(Rules.locks(locked, locked, NOW)); // same lock end: nothing new
        assertFalse(Rules.locks(before, new Counter(3, NOW, NOW_S - 1), NOW)); // already over
        assertTrue(Rules.locks(locked, new Counter(4, NOW, NOW_S + 120), NOW)); // extended
    }

    @Test
    void windowLocksOnTheCrossing() {
        Window seven = new Window(7, NOW - 1000);
        Window eight = new Window(8, NOW - 1000);
        assertTrue(Rules.windowLocks(seven, eight, 8, 600, NOW));
        assertFalse(Rules.windowLocks(eight, new Window(9, NOW - 1000), 8, 600, NOW));
        assertFalse(Rules.windowLocks(new Window(6, NOW - 1000), seven, 8, 600, NOW));
        assertFalse(Rules.windowLocks(seven, eight, 0, 600, NOW)); // off
    }

    // ---- lifespans: the index outlives every pair lock written under it

    @Test
    void pairLivesForTheResetTimeOrUntilItsLockEnds() {
        assertEquals(43200, Rules.pairLifespan(REALM, new Counter(1, NOW, 0), NOW));
        LockSettings shortReset = new LockSettings(3, 60, 900, 1, 60, 30, true);
        assertEquals(900, Rules.pairLifespan(shortReset, new Counter(3, NOW, NOW_S + 900), NOW));
        LockSettings noReset = new LockSettings(3, 60, 900, 1, 60, 0, true);
        assertEquals(1, Rules.pairLifespan(noReset, new Counter(1, NOW, 0), NOW)); // never 0
    }

    @Test
    void indexRaisedByAPairLockAndNeverLowered() {
        Index i = new Index("g1", NOW_S + 100, 0);
        assertEquals(new Index("g1", NOW_S + 900, 0), Rules.raise(i, new Counter(3, NOW, NOW_S + 900), NOW));
        assertSame(i, Rules.raise(i, new Counter(3, NOW, NOW_S + 50), NOW));
        assertSame(i, Rules.raise(i, new Counter(1, NOW, 0), NOW));
    }

    @Test
    void indexLifespanCoversTheLatestLockAndThePairJustWritten() {
        LockSettings shortReset = new LockSettings(3, 60, 900, 1, 60, 30, true);
        assertEquals(30, Rules.indexLifespan(shortReset, new Index("g", 0, 0), 0, NOW));
        assertEquals(500, Rules.indexLifespan(shortReset, new Index("g", NOW_S + 500, 0), 0, NOW));
        assertEquals(700, Rules.indexLifespan(shortReset, new Index("g", NOW_S + 500, 0), 700, NOW));
        LockSettings noReset = new LockSettings(3, 60, 900, 1, 60, 0, true);
        assertEquals(1, Rules.indexLifespan(noReset, new Index("g", 0, 0), 0, NOW));
        // whatever pair was just written, the index lives at least as long
        Counter after = new Counter(3, NOW, NOW_S + 900);
        long pair = Rules.pairLifespan(shortReset, after, NOW);
        assertTrue(Rules.indexLifespan(shortReset, Rules.raise(new Index("g", 0, 0), after, NOW), pair, NOW) >= pair);
    }

    // ---- the pool in Keycloak's per-user record

    @Test
    void poolResetsWhenTheCountStartsAgain() {
        Counter before = new Counter(5, NOW - 50_000_000L, 0);
        Counter after = LockoutMath.fail(before, REALM.pool(3), NOW); // past Failure Reset Time
        assertEquals(1, after.failures());
        assertTrue(Rules.poolResets(before, after));
        Counter next = LockoutMath.fail(new Counter(5, NOW - 1000, 0), REALM.pool(3), NOW);
        assertFalse(Rules.poolResets(new Counter(5, NOW - 1000, 0), next));
        assertFalse(Rules.poolResets(Counter.NONE, LockoutMath.fail(Counter.NONE, REALM, NOW)));
    }

    // ---- the pool's clock, in the index (Keycloak 26.8 keeps the per-user record alive with every failure)

    @Test
    void aNewGenerationClearsThePoolClock() {
        assertEquals(0, Rules.indexForFailure(new Index("g1", NOW_S + 60, NOW - 5000), false, () -> "new")
                .poolLastFailureMillis());
        assertEquals(0, Rules.indexForFailure(null, true, () -> "new").poolLastFailureMillis());
        // the same generation keeps it
        assertEquals(NOW - 5000, Rules.indexForFailure(new Index("g1", 0, NOW - 5000), true, () -> "new")
                .poolLastFailureMillis());
    }

    @Test
    void aPoolFailureSetsThePoolClockToNow() {
        Index i = new Index("g1", NOW_S + 100, NOW - 50_000);
        Counter after = LockoutMath.fail(Rules.poolCounter(1, 0, i), REALM.pool(3), NOW);
        assertEquals(new Index("g1", NOW_S + 100, NOW), Rules.afterPoolFailure(i, after));
    }

    @Test
    void aFamiliarFailureLeavesThePoolClock() {
        // a familiar failure touches the index only through its pair (raise)
        Index i = new Index("g1", NOW_S + 100, NOW - 50_000);
        assertEquals(NOW - 50_000, Rules.raise(i, new Counter(3, NOW, NOW_S + 900), NOW).poolLastFailureMillis());
        assertEquals(NOW - 50_000, Rules.raise(i, new Counter(1, NOW, 0), NOW).poolLastFailureMillis());
    }

    @Test
    void thePoolCounterTakesItsClockFromTheIndex() {
        assertEquals(new Counter(4, NOW - 7000, NOW_S + 30), Rules.poolCounter(4, NOW_S + 30, new Index("g", 0, NOW - 7000)));
        assertEquals(new Counter(4, 0, NOW_S + 30), Rules.poolCounter(4, NOW_S + 30, null));
    }

    @Test
    void thePoolResetsByItsOwnClockAfterAFamiliarFailure() {
        // The pool's last failure is past the Failure Reset Time; a familiar failure a moment ago set
        // the per-user record's lastFailure to then. The next pool failure starts the count again.
        LockSettings pool = REALM.pool(3);
        long poolLast = NOW - (pool.maxDeltaTimeSeconds() + 1) * 1000L;
        Counter after = LockoutMath.fail(Rules.poolCounter(5, 0, new Index("g", 0, poolLast)), pool, NOW);
        assertEquals(1, after.failures());
        // with the record's clock (a familiar failure 500 ms ago) it would have gone on to 6
        assertEquals(6, LockoutMath.fail(new Counter(5, NOW - 500, 0), pool, NOW).failures());
    }

    // ---- the pool takes no quick-login wait (the user's decision, 2026-12-05)

    @Test
    void twoPoolFailuresCloseTogetherDoNotLockThePool() {
        // Keycloak's defaults: Quick Login Check 1000 ms, Minimum Quick Login Wait 60 s.
        LockSettings realm = new LockSettings(30, 60, 900, 1000, 60, 43200, true);
        LockSettings pool = realm.pool(3);
        Counter first = LockoutMath.fail(Counter.NONE, pool, NOW - 1);
        Counter second = LockoutMath.fail(first, pool, NOW); // 1 ms later
        assertEquals(2, second.failures());
        assertFalse(second.lockedAt(NOW));
        // one address's own count takes the wait for the same two failures
        Counter pair = LockoutMath.fail(LockoutMath.fail(Counter.NONE, realm, NOW - 1), realm, NOW);
        assertTrue(pair.lockedAt(NOW));
        assertEquals(NOW_S + 60, pair.notBeforeSeconds());
    }

    @Test
    void thePoolStillLocksAtItsLimitHoweverFastTheFailuresCome() {
        LockSettings pool = new LockSettings(3, 60, 900, 1000, 60, 43200, true).pool(3);
        Counter c = Counter.NONE;
        for (int i = 0; i < 8; i++) {
            c = LockoutMath.fail(c, pool, NOW + i);
            assertFalse(c.lockedAt(NOW + i), "locked at failure " + (i + 1));
        }
        c = LockoutMath.fail(c, pool, NOW + 8); // the 9th: 3 x 3
        assertTrue(c.lockedAt(NOW + 8));
    }

    @Test
    void thePoolIsNotQuickEvenWhenTheClockStepsBack() {
        LockSettings pool = new LockSettings(30, 60, 900, 1000, 60, 43200, true).pool(3);
        Counter c = LockoutMath.fail(new Counter(1, NOW + 5000, 0), pool, NOW); // last failure "in the future"
        assertFalse(c.lockedAt(NOW));
    }

    // ---- the same-moment guard: which slots an attempt takes (spec §4.6)

    static final String POOL_SLOT = Records.pairKey("r1", "u1", Source.UNKNOWN);

    @Test
    void familiarSourceTakesItsOwnPairSlotOnly() {
        assertEquals(List.of(Records.pairKey("r1", "u1", A)), Rules.slotKeys("r1", "u1", A, true, 8));
        assertEquals(List.of(Records.pairKey("r1", "u1", A)), Rules.slotKeys("r1", "u1", A, true, 0));
        assertNotEquals(Rules.slotKeys("r1", "u1", A, true, 8), Rules.slotKeys("r1", "u1", B, true, 8));
    }

    @Test
    void unfamiliarKnownSourceTakesTheUsersPoolSlotAndTheSourcesSlot() {
        List<String> a = Rules.slotKeys("r1", "u1", A, false, 8);
        assertEquals(List.of(POOL_SLOT, Records.sourceKey("r1", A)), a);
        // the pool slot is the user's whatever the source; the source slot is the source's whatever the user
        assertEquals(POOL_SLOT, Rules.slotKeys("r1", "u1", B, false, 8).get(0));
        assertEquals(a.get(1), Rules.slotKeys("r1", "u2", A, false, 8).get(1));
        assertNotEquals(a.get(1), Rules.slotKeys("r1", "u1", B, false, 8).get(1));
        assertNotEquals(a.get(1), Rules.slotKeys("r2", "u1", A, false, 8).get(1));
    }

    @Test
    void noSourceSlotWhenTheSourceLimitIsOff() {
        assertEquals(List.of(POOL_SLOT), Rules.slotKeys("r1", "u1", A, false, 0));
    }

    @Test
    void unknownSourceTakesTheUsersPoolSlotOnly() {
        for (boolean familiar : new boolean[] {false, true}) {
            for (int limit : new int[] {0, 8}) {
                assertEquals(List.of(POOL_SLOT), Rules.slotKeys("r1", "u1", Source.UNKNOWN, familiar, limit));
            }
        }
        assertNotEquals(List.of(POOL_SLOT), Rules.slotKeys("r1", "u2", Source.UNKNOWN, false, 8));
    }

    @Test
    void theThreeKindsOfSlotNeverShareAKey() {
        String pair = Rules.slotKeys("r1", "u1", A, true, 8).get(0);
        List<String> unfamiliar = Rules.slotKeys("r1", "u1", A, false, 8);
        assertEquals(3, new HashSet<>(List.of(pair, unfamiliar.get(0), unfamiliar.get(1))).size());
    }

    // ---- outside a login

    @Test
    void adminSeesPairLocks() {
        Index running = new Index("g", NOW_S + 60, 0);
        assertTrue(Rules.lockedOutsideLogin(true, Counter.NONE, running, true, NOW));
        assertFalse(Rules.lockedOutsideLogin(true, Counter.NONE, running, false, NOW));
    }

    @Test
    void otherCallersSeeThePoolOnly() {
        Index running = new Index("g", NOW_S + 60, 0);
        Counter poolLocked = new Counter(9, NOW, NOW_S + 60);
        assertFalse(Rules.lockedOutsideLogin(false, Counter.NONE, running, true, NOW));
        assertFalse(Rules.lockedOutsideLogin(false, null, running, true, NOW));
        assertTrue(Rules.lockedOutsideLogin(false, poolLocked, null, true, NOW));
        assertTrue(Rules.lockedOutsideLogin(true, poolLocked, null, true, NOW));
        assertFalse(Rules.lockedOutsideLogin(false, new Counter(9, NOW, NOW_S - 1), running, true, NOW));
    }
}
