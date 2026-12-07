package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

class RecordsTest {
    @Test
    void roundTrip() {
        Counter c = new Counter(4, 1_000_000_000L, 1_000_120L);
        assertEquals(c, Records.counter(Records.encode(c, "g1")));
        assertEquals("g1", Records.generation(Records.encode(c, "g1")));
    }

    @Test
    void nullGenerationIsStoredAsEmpty() {
        Map<String, String> m = Records.encode(Counter.NONE, null);
        assertEquals("", Records.generation(m));
        assertEquals(Counter.NONE, Records.counter(m));
    }

    @Test
    void generationOfNothingIsNull() {
        assertNull(Records.generation(null));
        assertNull(Records.generation(Map.of("n", "1")));
    }

    @Test
    void windowRoundTrip() {
        Window w = new Window(7, 1_000_000_000L);
        assertEquals(w, Records.window(Records.encode(w)));
    }

    @Test
    void indexRoundTrip() {
        Index i = new Index("g1", 1_000_120L, 0);
        assertEquals(i, Records.index(Records.encode(i)));
        Index withPoolClock = new Index("g1", 1_000_120L, 999_000_123L);
        assertEquals(withPoolClock, Records.index(Records.encode(withPoolClock)));
    }

    @Test
    void indexWithoutAPoolClockReadsAsNone() {
        // an index written before the pool clock moved here
        assertEquals(new Index("g1", 5L, 0), Records.index(Map.of("gen", "g1", "until", "5")));
        assertNull(Records.index(Map.of("gen", "g1", "until", "5", "pool", "soon")));
    }

    @Test
    void malformedIsAbsent() {
        assertNull(Records.counter(null));
        assertNull(Records.counter(Map.of("n", "4")));
        assertNull(Records.counter(Map.of("n", "four", "last", "1", "nb", "2", "gen", "g")));
        assertNull(Records.counter(Map.of("n", "-1", "last", "1", "nb", "2", "gen", "g")));
        assertNull(Records.counter(Map.of("n", "99999999999", "last", "1", "nb", "2", "gen", "g")));
        assertNull(Records.index(Map.of("gen", "g")));
        assertNull(Records.index(null));
        assertNull(Records.index(Map.of("gen", "g", "until", "soon")));
        assertNull(Records.window(null));
        assertNull(Records.window(Map.of("n", "3")));
        assertNull(Records.window(Map.of("n", "x", "start", "1")));
        assertNull(Records.window(Map.of("n", "-2", "start", "1")));
    }

    @Test
    void keysAreDistinctPerRealmUserSource() {
        Source a = new Source(true, "203.0.113.7");
        assertNotEquals(Records.pairKey("r1", "u1", a), Records.pairKey("r2", "u1", a));
        assertNotEquals(Records.pairKey("r1", "u1", a), Records.familiarKey("r1", "u1", a));
        assertTrue(Records.sourceKey("r1", a).startsWith("ircbf:s:"));
    }

    @Test
    void keyFormats() {
        Source a = new Source(true, "203.0.113.7");
        assertEquals("ircbf:p:r:u:203.0.113.7", Records.pairKey("r", "u", a));
        assertEquals("ircbf:f:r:u:203.0.113.7", Records.familiarKey("r", "u", a));
        assertEquals("ircbf:s:r:203.0.113.7", Records.sourceKey("r", a));
        assertEquals("ircbf:i:r:u", Records.indexKey("r", "u"));
    }

    @Test
    void sourceKeysWithColonsStayDistinct() {
        Source v6 = new Source(true, "20010db8000a000b/64");
        Source odd = new Source(true, "a:b");
        Set<String> keys = new HashSet<>();
        for (String realm : new String[] {"r1", "r2"}) {
            for (String user : new String[] {"u1", "u2"}) {
                for (Source s : new Source[] {v6, odd, new Source(true, "b")}) {
                    assertTrue(keys.add(Records.pairKey(realm, user, s)));
                    assertTrue(keys.add(Records.familiarKey(realm, user, s)));
                }
            }
        }
    }

    private static long colons(String k) {
        return k.chars().filter(c -> c == ':').count();
    }

    @Test
    void colonsInRealmOrUserCannotCollide() {
        Source a = new Source(true, "203.0.113.7");
        assertNotEquals(Records.pairKey("a:b", "c", a), Records.pairKey("a", "b:c", a));
        assertNotEquals(Records.familiarKey("a:b", "c", a), Records.familiarKey("a", "b:c", a));
        assertNotEquals(Records.indexKey("a:b", "c"), Records.indexKey("a", "b:c"));
    }

    @Test
    void escapedKeysHaveOnlyTheFixedSeparators() {
        Source a = new Source(true, "a:b");
        String user = "f:1234:alice";
        assertEquals(4, colons(Records.pairKey("r:1", user, a)));
        assertEquals(4, colons(Records.familiarKey("r:1", user, a)));
        assertEquals(3, colons(Records.sourceKey("r:1", a)));
        assertEquals(3, colons(Records.indexKey("r:1", user)));
    }

    @Test
    void literalEscapeTextDiffersFromColon() {
        assertNotEquals(Records.indexKey("r", "a%3Ab"), Records.indexKey("r", "a:b"));
        assertNotEquals(Records.sourceKey("r", new Source(true, "a%3Ab")),
                Records.sourceKey("r", new Source(true, "a:b")));
    }

    @Test
    void plainKeyIsUnchanged() {
        assertEquals("ircbf:p:r1:u1:203.0.113.7",
                Records.pairKey("r1", "u1", new Source(true, "203.0.113.7")));
    }
}
