package io.github.evilnet.keycloak.bruteforce;

/**
 * The address a login is counted under. {@code key} is the normalised text: dotted IPv4, or the
 * IPv6 prefix as lower-case hex of the first {@code ipv6Prefix} bits followed by {@code /<prefix>}.
 */
public record Source(boolean known, String key) {
    public static final Source UNKNOWN = new Source(false, "?");
}
