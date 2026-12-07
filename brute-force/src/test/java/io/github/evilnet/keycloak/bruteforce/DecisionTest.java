package io.github.evilnet.keycloak.bruteforce;

import static io.github.evilnet.keycloak.bruteforce.Decision.countsOn;
import static io.github.evilnet.keycloak.bruteforce.Decision.lockedForAdmin;
import static io.github.evilnet.keycloak.bruteforce.Decision.refusedBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumSet;
import org.junit.jupiter.api.Test;

class DecisionTest {
    static final Source K = new Source(true, "203.0.113.7");
    static final long NOW = 1_000_000_000_000L;
    static final Counter OPEN = Counter.NONE;
    static final Counter LOCKED = new Counter(3, NOW - 1000, NOW / 1000 + 60);
    static final Window FULL = new Window(30, NOW - 1000);

    @Test
    void table() {
        assertEquals(EnumSet.of(Kind.PAIR), countsOn(K, true));
        assertEquals(EnumSet.of(Kind.PAIR, Kind.POOL, Kind.SOURCE), countsOn(K, false));
        assertEquals(EnumSet.of(Kind.POOL), countsOn(Source.UNKNOWN, false));
        assertEquals(EnumSet.of(Kind.POOL), countsOn(Source.UNKNOWN, true));
    }

    @Test
    void familiarIgnoresPoolAndSource() {
        assertNull(refusedBy(K, true, OPEN, true, LOCKED, FULL, 30, 600, NOW));
    }

    @Test
    void familiarStillLockedByItsOwnPair() {
        assertEquals(Kind.PAIR, refusedBy(K, true, LOCKED, true, OPEN, null, 30, 600, NOW));
    }

    @Test
    void strangerRefusedByPool() {
        assertEquals(Kind.POOL, refusedBy(K, false, OPEN, true, LOCKED, null, 30, 600, NOW));
    }

    @Test
    void strangerRefusedBySource() {
        assertEquals(Kind.SOURCE, refusedBy(K, false, OPEN, true, OPEN, FULL, 30, 600, NOW));
    }

    @Test
    void pairComesFirst() {
        assertEquals(Kind.PAIR, refusedBy(K, false, LOCKED, true, LOCKED, FULL, 30, 600, NOW));
        assertEquals(Kind.POOL, refusedBy(K, false, OPEN, true, LOCKED, FULL, 30, 600, NOW));
    }

    @Test
    void unknownRefusedOnlyByPool() {
        assertEquals(Kind.POOL, refusedBy(Source.UNKNOWN, false, null, false, LOCKED, null, 30, 600, NOW));
        assertNull(refusedBy(Source.UNKNOWN, false, LOCKED, true, OPEN, FULL, 30, 600, NOW));
        // an unknown source is never familiar, whatever the caller says
        assertEquals(Kind.POOL, refusedBy(Source.UNKNOWN, true, null, false, LOCKED, null, 30, 600, NOW));
    }

    @Test
    void staleGenerationPairLockIgnored() {
        assertNull(refusedBy(K, false, LOCKED, false, OPEN, null, 30, 600, NOW));
    }

    @Test
    void expiredLockIsOpen() {
        assertNull(refusedBy(K, false, LOCKED, true, OPEN, null, 30, 600, NOW + 3_600_000));
    }

    @Test
    void noRecordsNoRefusal() {
        assertNull(refusedBy(K, false, null, false, null, null, 30, 600, NOW));
    }

    @Test
    void adminSeesPoolOrPairLock() {
        assertTrue(lockedForAdmin(LOCKED, null, true, NOW));
        assertTrue(lockedForAdmin(OPEN, new Index("g1", NOW / 1000 + 60, 0), true, NOW));
        assertFalse(lockedForAdmin(OPEN, new Index("g1", NOW / 1000 - 1, 0), true, NOW));
        assertFalse(lockedForAdmin(OPEN, new Index("g1", NOW / 1000 + 60, 0), false, NOW));
        assertFalse(lockedForAdmin(LOCKED, null, false, NOW));
        assertFalse(lockedForAdmin(null, null, true, NOW));
    }
}
