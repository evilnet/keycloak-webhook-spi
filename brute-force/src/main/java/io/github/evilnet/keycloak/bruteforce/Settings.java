package io.github.evilnet.keycloak.bruteforce;

import java.util.function.Function;

/**
 * The provider's settings. Keycloak hands them over by their camel-case names
 * ({@code shared-addresses} arrives as {@code sharedAddresses}); a missing or blank value takes the
 * default. A bad value throws, naming the setting and the value, which stops Keycloak's start.
 */
public record Settings(CidrList shared, int poolFactor, long familiarTtlSeconds, int sourceLimit,
        long sourceWindowSeconds, int ipv6Prefix) {

    /** Bounds that keep the pool limit an int and every lifespan in milliseconds a long. */
    static final int MAX_POOL_FACTOR = 1000;
    static final int MAX_SOURCE_LIMIT = 1_000_000;

    public static Settings from(Function<String, String> get) {
        String sharedText = get.apply("sharedAddresses");
        CidrList shared;
        try {
            shared = CidrList.parse(sharedText);
        } catch (IllegalArgumentException e) {
            throw bad("sharedAddresses", sharedText, e.getMessage());
        }
        int poolFactor = (int) number(get, "poolFactor", 3, 1, MAX_POOL_FACTOR);
        long familiarTtl = number(get, "familiarTtl", 2_592_000L, 0, Integer.MAX_VALUE);
        int sourceLimit = (int) number(get, "sourceLimit", 30, 0, MAX_SOURCE_LIMIT);
        long sourceWindow = number(get, "sourceWindow", 600L, 1, Integer.MAX_VALUE);
        int ipv6Prefix = (int) number(get, "ipv6Prefix", 64, 1, 128);
        return new Settings(shared, poolFactor, familiarTtl, sourceLimit, sourceWindow, ipv6Prefix);
    }

    private static long number(Function<String, String> get, String name, long dflt, long min, long max) {
        String text = get.apply(name);
        if (text == null || text.isBlank()) {
            return dflt;
        }
        long v;
        try {
            v = Long.parseLong(text.trim());
        } catch (NumberFormatException e) {
            throw bad(name, text, "not a whole number");
        }
        if (v < min) {
            throw bad(name, text, "must be at least " + min);
        }
        if (v > max) {
            throw bad(name, text, "must be at most " + max);
        }
        return v;
    }

    /**
     * Names the setting as the admin typed it ({@code pool-factor}, as in
     * {@code --spi-brute-force-protector--irc-brute-force--pool-factor}) and as Keycloak passes it
     * ({@code poolFactor}).
     */
    private static IllegalArgumentException bad(String name, String value, String why) {
        return new IllegalArgumentException("irc-brute-force: " + kebab(name) + "=" + value + " (" + name + "): " + why);
    }

    /** {@code poolFactor} to {@code pool-factor}. */
    static String kebab(String camel) {
        StringBuilder b = new StringBuilder(camel.length() + 4);
        for (char c : camel.toCharArray()) {
            if (Character.isUpperCase(c)) {
                b.append('-').append(Character.toLowerCase(c));
            } else {
                b.append(c);
            }
        }
        return b.toString();
    }
}
