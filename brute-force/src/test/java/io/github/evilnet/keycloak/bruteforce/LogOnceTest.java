package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class LogOnceTest {
    @Test
    void firstTimePerKeyOnly() {
        LogOnce once = new LogOnce(10);
        assertTrue(once.first("r1/plain"));
        assertFalse(once.first("r1/plain"));
        assertTrue(once.first("r1/web"));
        assertTrue(once.first("r2/plain"));
    }

    @Test
    void stopsAddingAtTheBound() {
        LogOnce once = new LogOnce(2);
        assertTrue(once.first("a"));
        assertTrue(once.first("b"));
        assertFalse(once.first("c")); // full: a new key is not added, and not logged
        assertFalse(once.first("c"));
        assertFalse(once.first("a"));
        assertFalse(once.first("b"));
    }
}
