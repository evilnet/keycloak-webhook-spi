package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;

import org.junit.jupiter.api.Test;

class InFlightTest {
    @Test
    void oneHolderPerKey() {
        InFlight f = new InFlight(1000);
        assertEquals(InFlight.Slot.TAKEN, f.enter("u:a", "t1"));
        assertEquals(InFlight.Slot.HELD, f.enter("u:a", "t1"));
        assertEquals(InFlight.Slot.BUSY, f.enter("u:a", "t2"));
        assertEquals(InFlight.Slot.TAKEN, f.enter("u:b", "t2"));
        f.release("u:a", "t2"); // not the holder: nothing happens
        assertEquals(InFlight.Slot.BUSY, f.enter("u:a", "t2"));
        f.release("u:a", "t1");
        assertEquals(InFlight.Slot.TAKEN, f.enter("u:a", "t2"));
    }

    @Test
    void oldestDroppedPastTheBound() {
        InFlight f = new InFlight(2);
        f.enter("k1", "t1");
        f.enter("k2", "t2");
        f.enter("k3", "t3");
        assertEquals(InFlight.Slot.TAKEN, f.enter("k1", "t4"));
        assertEquals(InFlight.Slot.BUSY, f.enter("k3", "t4"));
    }

    @Test
    void enterAllTakesEveryKeyOrNone() {
        InFlight f = new InFlight(1000);
        assertEquals(InFlight.Slot.TAKEN, f.enter("s:x", "t2"));
        // busy on the second key: the first, taken on the way, is given back
        assertNull(f.enterAll(List.of("u:a", "s:x"), "t1"));
        assertEquals(InFlight.Slot.TAKEN, f.enter("u:a", "t3"));
        // busy on the first key: nothing taken
        assertNull(f.enterAll(List.of("u:a", "s:y"), "t1"));
        assertEquals(InFlight.Slot.TAKEN, f.enter("s:y", "t3"));
    }

    @Test
    void enterAllReportsOnlyWhatThisCallTook() {
        InFlight f = new InFlight(1000);
        assertEquals(List.of("u:a", "s:x"), f.enterAll(List.of("u:a", "s:x"), "t1"));
        assertEquals(List.of(), f.enterAll(List.of("u:a", "s:x"), "t1")); // held already, same request
        assertEquals(InFlight.Slot.BUSY, f.enter("s:x", "t2"));
        // a busy answer while holding some from earlier in the same request keeps those
        assertEquals(InFlight.Slot.TAKEN, f.enter("s:z", "t2"));
        assertNull(f.enterAll(List.of("u:a", "s:z"), "t1"));
        assertEquals(InFlight.Slot.HELD, f.enter("u:a", "t1"));
    }

    @Test
    void releaseAllFreesOnlyWhatTheOwnerHolds() {
        InFlight f = new InFlight(1000);
        f.enterAll(List.of("u:a", "s:x"), "t1");
        assertEquals(InFlight.Slot.TAKEN, f.enter("u:b", "t2"));
        f.releaseAll(List.of("u:a", "s:x", "u:b"), "t1");
        assertEquals(InFlight.Slot.TAKEN, f.enter("u:a", "t3"));
        assertEquals(InFlight.Slot.TAKEN, f.enter("s:x", "t3"));
        assertEquals(InFlight.Slot.BUSY, f.enter("u:b", "t3"));
    }
}
