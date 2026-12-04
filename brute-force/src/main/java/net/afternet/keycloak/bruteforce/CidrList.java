package net.afternet.keycloak.bruteforce;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/** A set of CIDR ranges. Entries are numeric literals only; no name is ever resolved. */
public final class CidrList {
    private record Range(byte[] net, int prefix) {}

    private final List<Range> ranges;

    private CidrList(List<Range> ranges) {
        this.ranges = ranges;
    }

    /** Comma-separated {@code addr[/prefix]} entries. Null or empty matches nothing. */
    public static CidrList parse(String csv) {
        List<Range> out = new ArrayList<>();
        if (csv != null) {
            for (String raw : csv.split(",")) {
                String entry = raw.trim();
                if (entry.isEmpty()) continue;
                out.add(parseEntry(entry));
            }
        }
        return new CidrList(List.copyOf(out));
    }

    private static Range parseEntry(String entry) {
        int slash = entry.indexOf('/');
        String addrText = slash < 0 ? entry : entry.substring(0, slash);
        byte[] a = parseLiteral(addrText);
        if (a == null) throw new IllegalArgumentException("invalid address in CIDR entry: " + entry);
        boolean mapped = a.length == 4 && addrText.indexOf(':') >= 0;
        int prefix = a.length * 8;
        if (slash >= 0) {
            String p = entry.substring(slash + 1);
            if (p.isEmpty() || p.length() > 3 || !p.chars().allMatch(c -> c >= '0' && c <= '9'))
                throw new IllegalArgumentException("invalid prefix in CIDR entry: " + entry);
            prefix = Integer.parseInt(p);
            // a prefix on a v4-mapped v6 literal counts from the v6 start
            if (mapped) prefix -= 96;
            if (prefix < 0 || prefix > a.length * 8)
                throw new IllegalArgumentException("prefix out of range in CIDR entry: " + entry);
        }
        return new Range(a, prefix);
    }

    public boolean contains(InetAddress addr) {
        byte[] a = normalise(addr);
        for (Range r : ranges) {
            if (r.net.length == a.length && matches(r.net, a, r.prefix)) return true;
        }
        return false;
    }

    private static boolean matches(byte[] net, byte[] a, int prefix) {
        int full = prefix / 8;
        for (int i = 0; i < full; i++) if (net[i] != a[i]) return false;
        int rem = prefix % 8;
        if (rem == 0) return true;
        int mask = (0xFF << (8 - rem)) & 0xFF;
        return (net[full] & mask) == (a[full] & mask);
    }

    /** The address bytes: 4 for IPv4 (including v4-mapped IPv6), 16 for IPv6. */
    static byte[] normalise(InetAddress addr) {
        byte[] b = addr.getAddress();
        if (b.length == 16 && isMapped(b)) return java.util.Arrays.copyOfRange(b, 12, 16);
        return b;
    }

    private static boolean isMapped(byte[] b) {
        for (int i = 0; i < 10; i++) if (b[i] != 0) return false;
        return b[10] == (byte) 0xFF && b[11] == (byte) 0xFF;
    }

    /**
     * Parse one numeric address literal into its normalised bytes (4 or 16), or null when the text
     * is not exactly one literal. Never consults DNS; does no trimming; rejects scope ids and brackets.
     */
    static byte[] parseLiteral(String s) {
        if (s == null || s.isEmpty() || s.length() > 45) return null;
        if (s.indexOf(':') < 0) return parseV4(s);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
            if (!ok) return null;
        }
        try {
            // text containing ':' is parsed as an IPv6 literal by the JDK; it is never looked up
            return normalise(InetAddress.getByName(s));
        } catch (java.net.UnknownHostException e) {
            return null;
        }
    }

    private static byte[] parseV4(String s) {
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return null;
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3) return null;
            if (p.length() > 1 && p.charAt(0) == '0') return null;
            int v = 0;
            for (int j = 0; j < p.length(); j++) {
                char c = p.charAt(j);
                if (c < '0' || c > '9') return null;
                v = v * 10 + (c - '0');
            }
            if (v > 255) return null;
            out[i] = (byte) v;
        }
        return out;
    }
}
