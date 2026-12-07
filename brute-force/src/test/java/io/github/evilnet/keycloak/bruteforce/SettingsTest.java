package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class SettingsTest {
    @Test
    void defaults() {
        Settings s = Settings.from(k -> null);
        assertEquals(3, s.poolFactor());
        assertEquals(2_592_000L, s.familiarTtlSeconds());
        assertEquals(30, s.sourceLimit());
        assertEquals(600L, s.sourceWindowSeconds());
        assertEquals(64, s.ipv6Prefix());
    }

    @Test
    void badValuesNamed() {
        for (var bad : Map.of("poolFactor", "0", "sourceWindow", "soon", "ipv6Prefix", "129", "familiarTtl", "-1",
                "sharedAddresses", "10.0.0.0/33").entrySet()) {
            var e = assertThrows(IllegalArgumentException.class,
                    () -> Settings.from(k -> k.equals(bad.getKey()) ? bad.getValue() : null));
            assertTrue(e.getMessage().contains(bad.getKey()) && e.getMessage().contains(bad.getValue()), e.getMessage());
        }
    }

    @Test
    void upperBoundsKeepThePoolLimitInAnInt() {
        for (var bad : List.of(Map.entry("poolFactor", "1001"), Map.entry("sourceLimit", "1000001"),
                Map.entry("sourceLimit", "-1"))) {
            var e = assertThrows(IllegalArgumentException.class,
                    () -> Settings.from(k -> k.equals(bad.getKey()) ? bad.getValue() : null));
            assertTrue(e.getMessage().startsWith("irc-brute-force: " + Settings.kebab(bad.getKey()) + "="
                    + bad.getValue() + " (" + bad.getKey() + "): "), e.getMessage());
        }
        Settings s = Settings.from(Map.of("poolFactor", "1000", "sourceLimit", "1000000")::get);
        assertEquals(1000, s.poolFactor());
        assertEquals(1_000_000, s.sourceLimit());
    }

    @Test
    void valuesRead() throws Exception {
        Map<String, String> m = Map.of("sharedAddresses", "192.0.2.0/24, 2001:db8::/32", "poolFactor", "5",
                "familiarTtl", "0", "sourceLimit", "0", "sourceWindow", "60", "ipv6Prefix", "48");
        Settings s = Settings.from(m::get);
        assertEquals(5, s.poolFactor());
        assertEquals(0L, s.familiarTtlSeconds());
        assertEquals(0, s.sourceLimit());
        assertEquals(60L, s.sourceWindowSeconds());
        assertEquals(48, s.ipv6Prefix());
        assertTrue(s.shared().contains(InetAddress.getByName("192.0.2.5")));
        assertTrue(s.shared().contains(InetAddress.getByName("2001:db8::1")));
        assertFalse(s.shared().contains(InetAddress.getByName("198.51.100.1")));
    }

    @Test
    void blankMeansDefault() {
        Settings s = Settings.from(k -> " ");
        assertEquals(3, s.poolFactor());
        assertFalse(s.shared().contains(InetAddress.getLoopbackAddress()));
    }

    @Test
    void errorsNameTheSettingAsTypedAndAsKeycloakPassesIt() {
        var e = assertThrows(IllegalArgumentException.class,
                () -> Settings.from(k -> k.equals("poolFactor") ? "0" : null));
        assertEquals("irc-brute-force: pool-factor=0 (poolFactor): must be at least 1", e.getMessage());
        e = assertThrows(IllegalArgumentException.class,
                () -> Settings.from(k -> k.equals("sharedAddresses") ? "10.0.0.0/33" : null));
        assertTrue(e.getMessage().startsWith("irc-brute-force: shared-addresses=10.0.0.0/33 (sharedAddresses): "),
                e.getMessage());
        assertEquals("ipv6-prefix", Settings.kebab("ipv6Prefix"));
        assertEquals("familiar-ttl", Settings.kebab("familiarTtl"));
    }

    /**
     * What the server info page lists is what {@link Settings#from} reads, each with its default,
     * under the name an admin types (Keycloak's own providers list theirs that way).
     */
    @Test
    void theFactoryListsEverySettingItReads() {
        java.util.Set<String> asked = new java.util.TreeSet<>();
        Settings.from(name -> {
            asked.add(Settings.kebab(name));
            return null;
        });
        java.util.Map<String, Object> listed = new java.util.TreeMap<>();
        for (org.keycloak.provider.ProviderConfigProperty p : new IrcBruteForceProtectorFactory().getConfigMetadata()) {
            listed.put(p.getName(), p.getDefaultValue());
            assertTrue(p.getHelpText() != null && !p.getHelpText().isBlank(), p.getName());
        }
        assertEquals(asked, listed.keySet());
        assertEquals("3", String.valueOf(listed.get("pool-factor")));
        assertEquals("64", String.valueOf(listed.get("ipv6-prefix")));
    }
}
