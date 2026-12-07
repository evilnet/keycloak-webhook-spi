package io.github.evilnet.keycloak.bruteforce;

import static io.github.evilnet.keycloak.bruteforce.SourceResolver.resolve;
import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class SourceResolverTest {
    static final CidrList NONE = CidrList.parse("");

    @Test void relayWithHeader()   { assertEquals(new Source(true, "203.0.113.7"), resolve(true, "203.0.113.7", "10.1.2.9", NONE, 64)); }
    @Test void relayWithoutHeader(){ assertEquals(Source.UNKNOWN, resolve(true, null, "10.1.2.9", NONE, 64)); }

    @Test void relayNeverItsOwnAddress() {
        for (String h : new String[]{"", " ", "1.2.3.4, 5.6.7.8", "[::1]", "fe80::1%eth0", "1.2.3.4\r\nX: y",
                "999.1.1.1", "host.example", " 1.2.3.4", "1.2.3.4 ", "x".repeat(300)})
            assertEquals(Source.UNKNOWN, resolve(true, h, "10.1.2.9", NONE, 64), h);
    }

    @Test void nonRelayIgnoresHeader() { assertEquals(new Source(true, "198.51.100.4"), resolve(false, "203.0.113.7", "198.51.100.4", NONE, 64)); }
    @Test void mappedV4IsV4()      { assertEquals(new Source(true, "203.0.113.7"), resolve(true, "::ffff:203.0.113.7", "x", NONE, 64)); }

    @Test void v6CountsByPrefix() {
        assertEquals(resolve(true, "2001:db8:a:b:1::1", "x", NONE, 64), resolve(true, "2001:db8:a:b:ffff::2", "x", NONE, 64));
        assertNotEquals(resolve(true, "2001:db8:a:b::1", "x", NONE, 64), resolve(true, "2001:db8:a:c::1", "x", NONE, 64));
        assertEquals(new Source(true, "20010db8000a000b/64"), resolve(true, "2001:DB8:a:b::1", "x", NONE, 64));
    }

    @Test void sharedBecomesUnknown() {
        CidrList shared = CidrList.parse("192.0.2.0/24,2001:db8:2:3:4::/80");
        assertEquals(Source.UNKNOWN, resolve(true, "192.0.2.5", "x", shared, 64));          // by header
        assertEquals(Source.UNKNOWN, resolve(false, null, "192.0.2.5", shared, 64));        // by connection
        assertEquals(Source.UNKNOWN, resolve(true, "2001:db8:2:3:4::9", "x", shared, 64));  // matched before the /64 collapse
    }

    @Test void unparsableConnectionIsUnknown() { assertEquals(Source.UNKNOWN, resolve(false, null, "not-an-address", NONE, 64)); }

    @Test void malformedV6IsUnknown() {
        for (String h : new String[]{"1::2::3", "1:2:3:4:5:6:7:8:9", "abc:def", "1.2.3.4:80", ":1:2:3:4:5:6:7",
                "1:2:3:4:5:6:7:", "12345::1", "::ffff:1.2.3", "::ffff:01.2.3.4", ":::", "1:::2", "g::1"})
            assertEquals(Source.UNKNOWN, resolve(true, h, "10.1.2.9", NONE, 64), h);
    }

    @Test void wellFormedV6IsKnown() {
        for (String h : new String[]{"::", "::1", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "1::", "::1.2.3.4"})
            assertTrue(resolve(true, h, "10.1.2.9", NONE, 64).known(), h);
        assertEquals(resolve(true, "2001:DB8:A:B::1", "x", NONE, 64), resolve(true, "2001:db8:a:b::1", "x", NONE, 64));
        assertEquals(resolve(true, "203.0.113.7", "x", NONE, 64), resolve(true, "::ffff:203.0.113.7", "x", NONE, 64));
    }
}
