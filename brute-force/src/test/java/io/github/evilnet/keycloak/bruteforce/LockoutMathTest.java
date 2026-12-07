package io.github.evilnet.keycloak.bruteforce;

import static io.github.evilnet.keycloak.bruteforce.LockoutMath.fail;
import static io.github.evilnet.keycloak.bruteforce.LockoutMath.failWindow;
import static io.github.evilnet.keycloak.bruteforce.LockoutMath.windowLocked;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

class LockoutMathTest {
    private static final LockSettings S = new LockSettings(3, 60, 900, 1000, 60, 43200, false);

    @Test void locksAtTheFactor() {
        Counter c = Counter.NONE; long t = 1_000_000_000L;
        c = fail(c, S, t); c = fail(c, S, t += 5000);
        assertFalse(c.lockedAt(t));
        c = fail(c, S, t += 5000);                       // third
        assertTrue(c.lockedAt(t));
        assertEquals(t / 1000 + 60, c.notBeforeSeconds());
        assertFalse(c.lockedAt(t + 60_000));
    }

    @Test void linearGrowsAndIsCapped() {
        Counter c = Counter.NONE; long t = 1_000_000_000L;
        for (int i = 0; i < 4; i++) c = fail(c, S, t += 5000);
        assertEquals(t / 1000 + 120, c.notBeforeSeconds());
        for (int i = 0; i < 40; i++) c = fail(c, S, t += 5000);
        assertEquals(t / 1000 + 900, c.notBeforeSeconds());
    }

    @Test void multipleLocksOnEachMultiple() {
        LockSettings m = new LockSettings(3, 60, 900, 1000, 60, 43200, true);
        Counter c = Counter.NONE; long t = 1_000_000_000L;
        for (int i = 0; i < 3; i++) c = fail(c, m, t += 5000);
        assertEquals(t / 1000 + 60, c.notBeforeSeconds());
        long third = c.notBeforeSeconds();
        c = fail(c, m, t += 5000);                       // 4/3 = 1 → still 60 from now
        assertEquals(t / 1000 + 60, c.notBeforeSeconds());
        assertTrue(c.notBeforeSeconds() > third);
    }

    @Test void quickLogin() {
        Counter c = fail(Counter.NONE, S, 1_000_000_000L);
        c = fail(c, S, 1_000_000_500L);                  // 500 ms later, below the factor
        assertEquals(1_000_000_500L / 1000 + 60, c.notBeforeSeconds());
    }

    @Test void resetAfterMaxDelta() {
        Counter c = Counter.NONE; long t = 1_000_000_000L;
        c = fail(c, S, t); c = fail(c, S, t += 5000);
        c = fail(c, S, t += 43_201_000L);
        assertEquals(1, c.failures());
    }

    /**
     * 26.8.2 records the time of the failure that started the count again (26.4.7 cleared it, so
     * the next failure was never quick and never reset): the next one is measured from it.
     */
    @Test void afterAResetTheNextFailureIsMeasuredFromIt() {
        Counter c = Counter.NONE; long t = 1_000_000_000L;
        c = fail(c, S, t); c = fail(c, S, t += 5000);
        c = fail(c, S, t += 43_201_000L);               // reset: 1
        assertEquals(t, c.lastFailureMillis());
        c = fail(c, S, t += 500);                        // 2, below the factor, 500 ms later: quick
        assertEquals(2, c.failures());
        assertEquals(t / 1000 + 60, c.notBeforeSeconds());
    }

    @Test void poolFactor() {
        LockSettings pool = S.pool(3);
        assertEquals(9, pool.failureFactor());
        // everything else as the realm has it, except the quick-login rule
        assertEquals(new LockSettings(9, S.waitIncrementSeconds(), S.maxFailureWaitSeconds(), LockSettings.NEVER_QUICK,
                0, S.maxDeltaTimeSeconds(), S.multiple()), pool);
    }

    @Test void zeroSettings() {
        for (LockSettings z : List.of(new LockSettings(0, 60, 900, 1000, 60, 43200, true),
                                      new LockSettings(0, 60, 900, 1000, 60, 43200, false),
                                      new LockSettings(3, 0, 0, 0, 0, 0, false))) {
            Counter c = Counter.NONE; long t = 1_000_000_000L;
            for (int i = 0; i < 10; i++) c = fail(c, z, t += 5000);   // no exception
        }
        Counter c = Counter.NONE; long t = 1_000_000_000L;            // the bed's realm today: max wait 0 → never locks
        LockSettings bed = new LockSettings(30, 60, 0, 1000, 0, 43200, false);
        for (int i = 0; i < 100; i++) c = fail(c, bed, t += 5000);
        assertFalse(c.lockedAt(t));
    }

    @Test void window() {
        Window w = new Window(0, 0); long t = 1_000_000_000L;
        for (int i = 0; i < 29; i++) w = failWindow(w, 600, t + i);
        assertFalse(windowLocked(w, 30, 600, t + 30));
        w = failWindow(w, 600, t + 30);
        assertTrue(windowLocked(w, 30, 600, t + 31));
        assertFalse(windowLocked(w, 30, 600, t + 600_001));           // window over
        assertEquals(1, failWindow(w, 600, t + 600_001).failures());  // a new window starts
        assertFalse(windowLocked(w, 0, 600, t + 31));                 // limit 0 = off
    }

    @Test
    void poolLimitStopsAtTheLargestIntInsteadOfWrapping() {
        LockSettings realm = new LockSettings(Integer.MAX_VALUE / 2, 60, 900, 1000, 60, 43200, false);
        assertEquals(Integer.MAX_VALUE, realm.pool(3).failureFactor());
        assertEquals(90, new LockSettings(30, 60, 900, 1000, 60, 43200, false).pool(3).failureFactor());
    }
}
