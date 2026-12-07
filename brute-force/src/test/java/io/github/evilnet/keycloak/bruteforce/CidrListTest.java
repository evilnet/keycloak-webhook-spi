package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.*;

import java.net.InetAddress;
import org.junit.jupiter.api.Test;

class CidrListTest {
    static InetAddress addr(String s) {
        try {
            return InetAddress.getByName(s); // numeric literals only: no DNS
        } catch (Exception e) {
            throw new IllegalArgumentException(s, e);
        }
    }

    @Test void matches() {
        CidrList l = CidrList.parse("192.0.2.0/24, 2001:db8:1::/48,2001:db8:2:3:4::/80 ,198.51.100.7");
        assertTrue(l.contains(addr("192.0.2.200")));
        assertFalse(l.contains(addr("192.0.3.1")));
        assertTrue(l.contains(addr("198.51.100.7")));          // bare address = /32
        assertTrue(l.contains(addr("2001:db8:1:ffff::1")));    // shorter than /64
        assertTrue(l.contains(addr("2001:db8:2:3:4::9")));     // longer than /64
        assertFalse(l.contains(addr("2001:db8:2:3:5::9")));
        assertTrue(l.contains(addr("::ffff:192.0.2.9")));      // mapped IPv4 matches the v4 entry
    }

    @Test void emptyMatchesNothing() {
        assertFalse(CidrList.parse("").contains(addr("192.0.2.1")));
        assertFalse(CidrList.parse(null).contains(addr("192.0.2.1")));
        assertFalse(CidrList.parse("  , ,").contains(addr("192.0.2.1")));
    }

    @Test void invalidEntryNamed() {
        var e = assertThrows(IllegalArgumentException.class, () -> CidrList.parse("192.0.2.0/24,10.0.0.0/33"));
        assertTrue(e.getMessage().contains("10.0.0.0/33"));
        assertThrows(IllegalArgumentException.class, () -> CidrList.parse("example.org/24")); // never a DNS lookup
        assertThrows(IllegalArgumentException.class, () -> CidrList.parse("example.org"));
        for (String bad : new String[]{"10.0.0.0/08", "10.0.0.0/008"}) {
            var z = assertThrows(IllegalArgumentException.class, () -> CidrList.parse(bad));
            assertTrue(z.getMessage().contains(bad));
        }
    }
}
