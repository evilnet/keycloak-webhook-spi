package io.github.evilnet.keycloak.bruteforce;

import java.util.List;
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

    /** A setting as the server info page shows it: Keycloak's name for it, its default as text, what it does. */
    record Described(String name, String type, String dflt, String help) {
    }

    private static final long POOL_FACTOR = 3;
    private static final long FAMILIAR_TTL = 2_592_000L;
    private static final long SOURCE_LIMIT = 30;
    private static final long SOURCE_WINDOW = 600;
    private static final long IPV6_PREFIX = 64;

    /** Every setting {@link #from} reads. */
    static final List<Described> DESCRIBED = List.of(
            new Described("sharedAddresses", "string", null,
                    "Addresses many people share, as comma-separated CIDRs: a login from one counts per account only."),
            new Described("poolFactor", "int", Long.toString(POOL_FACTOR),
                    "The per-account limit for all strangers together is Max Login Failures times this (1 to "
                            + MAX_POOL_FACTOR + ")."),
            new Described("familiarTtl", "int", Long.toString(FAMILIAR_TTL),
                    "Seconds an address stays familiar after the owner's last successful login from it; 0: never familiar."),
            new Described("sourceLimit", "int", Long.toString(SOURCE_LIMIT),
                    "Failures from one address across all accounts, per source-window, before that address is refused"
                            + " for every account it is not familiar to; 0 turns this off."),
            new Described("sourceWindow", "int", Long.toString(SOURCE_WINDOW), "The window for source-limit, in seconds."),
            new Described("ipv6Prefix", "int", Long.toString(IPV6_PREFIX),
                    "An IPv6 address counts as its first this many bits (1 to 128)."));

    public static Settings from(Function<String, String> get) {
        String sharedText = get.apply("sharedAddresses");
        CidrList shared;
        try {
            shared = CidrList.parse(sharedText);
        } catch (IllegalArgumentException e) {
            throw bad("sharedAddresses", sharedText, e.getMessage());
        }
        int poolFactor = (int) number(get, "poolFactor", POOL_FACTOR, 1, MAX_POOL_FACTOR);
        long familiarTtl = number(get, "familiarTtl", FAMILIAR_TTL, 0, Integer.MAX_VALUE);
        int sourceLimit = (int) number(get, "sourceLimit", SOURCE_LIMIT, 0, MAX_SOURCE_LIMIT);
        long sourceWindow = number(get, "sourceWindow", SOURCE_WINDOW, 1, Integer.MAX_VALUE);
        int ipv6Prefix = (int) number(get, "ipv6Prefix", IPV6_PREFIX, 1, 128);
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
