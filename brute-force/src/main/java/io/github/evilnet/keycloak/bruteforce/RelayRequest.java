package io.github.evilnet.keycloak.bruteforce;

import java.util.function.Supplier;

/** What kind of request is asking: the pure part of the provider's request tests. */
public final class RelayRequest {
    private RelayRequest() {
    }

    /**
     * Whether the client of this request authenticated itself as a relay, so that its
     * {@code X-IRC-Client-Address} header may be believed.
     *
     * <p>Keycloak sets the client in the context on many paths, the browser login among them,
     * before (or without) any client authentication; nothing in the context says the client
     * authenticated. The token endpoint does: it runs client authentication for every grant but
     * UMA and pre-authorized code, and refuses a bearer-only client. So the header counts only for
     * the password grant at the realm's token endpoint, from a confidential (not public, which
     * passes without a secret), not bearer-only client marked {@code irc.relay=true}.
     *
     * @param path      the request path relative to Keycloak's base URI (decoded), with or without a leading slash
     * @param grantType reads the {@code grant_type} form parameter; called only at the token endpoint
     */
    public static boolean authenticatedRelay(String path, String realmName, Supplier<String> grantType,
            boolean publicClient, boolean bearerOnly, String relayAttribute) {
        if (publicClient || bearerOnly || !"true".equals(relayAttribute)) {
            return false;
        }
        return passwordGrant(path, realmName, grantType);
    }

    /** The password grant at the realm's token endpoint; the form is read only at that endpoint. */
    private static boolean passwordGrant(String path, String realmName, Supplier<String> grantType) {
        if (path == null || realmName == null
                || !strip(path).equals("realms/" + realmName + "/protocol/openid-connect/token")) {
            return false;
        }
        return "password".equals(grantType.get());
    }

    /**
     * Whether the client of this request is a confidential client on the password grant at the
     * realm's token endpoint (so it authenticated, as a relay would) that is not marked
     * {@code irc.relay=true}: a relay someone forgot to mark, if it sends the address header.
     * Same parameters as {@link #authenticatedRelay}.
     */
    public static boolean unmarkedRelay(String path, String realmName, Supplier<String> grantType,
            boolean publicClient, boolean bearerOnly, String relayAttribute) {
        if (publicClient || bearerOnly || "true".equals(relayAttribute)) {
            return false;
        }
        return passwordGrant(path, realmName, grantType);
    }

    /** Whether the request is a call to the admin REST API (the console's lock status, unlock, user update). */
    public static boolean adminRequest(String path) {
        return path != null && strip(path).startsWith("admin/");
    }

    private static String strip(String path) {
        return path.startsWith("/") ? path.substring(1) : path;
    }
}
