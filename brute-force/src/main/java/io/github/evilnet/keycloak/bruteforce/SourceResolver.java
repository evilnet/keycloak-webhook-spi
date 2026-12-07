package io.github.evilnet.keycloak.bruteforce;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** Works out the {@link Source} a login is counted under. Pure: no Keycloak types, no DNS. */
public final class SourceResolver {
    private SourceResolver() {}

    /**
     * @param relayClient    the login came from a trusted relay; only then is the header consulted
     * @param headerValue    the relay's forwarded-address header, untrimmed; may be null
     * @param connectionAddr the address of the connection itself
     * @param shared         addresses shared by many users (never counted)
     * @param ipv6Prefix     IPv6 addresses are counted by their first this-many bits (1..128)
     */
    public static Source resolve(boolean relayClient, String headerValue, String connectionAddr,
                                 CidrList shared, int ipv6Prefix) {
        if (ipv6Prefix < 1 || ipv6Prefix > 128)
            throw new IllegalArgumentException("ipv6Prefix out of range: " + ipv6Prefix);
        // A relay's own address is never a source; a web client has no say in its own.
        byte[] a = CidrList.parseLiteral(relayClient ? headerValue : connectionAddr);
        if (a == null) return Source.UNKNOWN;
        try {
            if (shared != null && shared.contains(InetAddress.getByAddress(a))) return Source.UNKNOWN;
        } catch (UnknownHostException e) {
            return Source.UNKNOWN; // unreachable: length is 4 or 16
        }
        return new Source(true, a.length == 4 ? dotted(a) : v6Key(a, ipv6Prefix));
    }

    private static String dotted(byte[] a) {
        return (a[0] & 0xFF) + "." + (a[1] & 0xFF) + "." + (a[2] & 0xFF) + "." + (a[3] & 0xFF);
    }

    private static String v6Key(byte[] a, int prefix) {
        StringBuilder sb = new StringBuilder();
        int bytes = (prefix + 7) / 8;
        for (int i = 0; i < bytes; i++) {
            int v = a[i] & 0xFF;
            int keep = Math.min(8, prefix - i * 8);
            v &= (0xFF << (8 - keep)) & 0xFF;
            sb.append(String.format("%02x", v));
        }
        return sb.append('/').append(prefix).toString();
    }
}
