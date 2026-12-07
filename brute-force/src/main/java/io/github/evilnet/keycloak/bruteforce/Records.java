package io.github.evilnet.keycloak.bruteforce;

import java.util.Map;

/**
 * How records are stored: the keys, and string maps for the values. A decoder returns
 * {@code null} (no record) for a null map, a missing field, text where a number belongs or a
 * negative count; it never throws.
 */
public final class Records {
    private Records() {
    }

    /** Makes a key component unambiguous: {@code %} becomes {@code %25}, then {@code :} becomes {@code %3A}. */
    private static String esc(String part) {
        return part.replace("%", "%25").replace(":", "%3A");
    }

    public static String pairKey(String realmId, String userId, Source s) {
        return "ircbf:p:" + esc(realmId) + ":" + esc(userId) + ":" + esc(s.key());
    }

    public static String familiarKey(String realmId, String userId, Source s) {
        return "ircbf:f:" + esc(realmId) + ":" + esc(userId) + ":" + esc(s.key());
    }

    public static String sourceKey(String realmId, Source s) {
        return "ircbf:s:" + esc(realmId) + ":" + esc(s.key());
    }

    public static String indexKey(String realmId, String userId) {
        return "ircbf:i:" + esc(realmId) + ":" + esc(userId);
    }

    public static Map<String, String> encode(Counter c, String generation) {
        return Map.of("n", Integer.toString(c.failures()),
                "last", Long.toString(c.lastFailureMillis()),
                "nb", Long.toString(c.notBeforeSeconds()),
                "gen", generation == null ? "" : generation);
    }

    public static Counter counter(Map<String, String> m) {
        try {
            if (m == null) {
                return null;
            }
            int n = Integer.parseInt(m.get("n"));
            if (n < 0) {
                return null;
            }
            return new Counter(n, Long.parseLong(m.get("last")), Long.parseLong(m.get("nb")));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** The generation a counter was written under; {@code null} when the map has none. */
    public static String generation(Map<String, String> m) {
        return m == null ? null : m.get("gen");
    }

    public static Map<String, String> encode(Window w) {
        return Map.of("n", Integer.toString(w.failures()), "start", Long.toString(w.startMillis()));
    }

    public static Window window(Map<String, String> m) {
        try {
            if (m == null) {
                return null;
            }
            int n = Integer.parseInt(m.get("n"));
            if (n < 0) {
                return null;
            }
            return new Window(n, Long.parseLong(m.get("start")));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static Map<String, String> encode(Index i) {
        return Map.of("gen", i.generation() == null ? "" : i.generation(),
                "until", Long.toString(i.pairLockedUntilSeconds()),
                "pool", Long.toString(i.poolLastFailureMillis()));
    }

    public static Index index(Map<String, String> m) {
        try {
            if (m == null || m.get("gen") == null) {
                return null;
            }
            String pool = m.get("pool"); // absent in an index written before the pool clock moved here
            return new Index(m.get("gen"), Long.parseLong(m.get("until")), pool == null ? 0 : Long.parseLong(pool));
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
