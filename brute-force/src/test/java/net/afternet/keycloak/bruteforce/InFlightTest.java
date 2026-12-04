package net.afternet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertEquals;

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
}
