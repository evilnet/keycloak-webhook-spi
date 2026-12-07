package io.github.evilnet.keycloak.bruteforce;

import static io.github.evilnet.keycloak.bruteforce.RelayRequest.adminRequest;
import static io.github.evilnet.keycloak.bruteforce.RelayRequest.authenticatedRelay;
import static io.github.evilnet.keycloak.bruteforce.RelayRequest.unmarkedRelay;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

class RelayRequestTest {
    static final String TOKEN = "realms/r1/protocol/openid-connect/token";

    @Test
    void passwordGrantAtTheTokenEndpointByAConfidentialRelay() {
        assertTrue(authenticatedRelay(TOKEN, "r1", () -> "password", false, false, "true"));
        assertTrue(authenticatedRelay("/" + TOKEN, "r1", () -> "password", false, false, "true"));
    }

    @Test
    void anyOtherRequestIsNotARelay() {
        // the browser flow: the client is in the context, but it never authenticated
        assertFalse(authenticatedRelay("realms/r1/login-actions/authenticate", "r1", () -> "password", false, false, "true"));
        assertFalse(authenticatedRelay("realms/r1/protocol/openid-connect/auth", "r1", () -> null, false, false, "true"));
        assertFalse(authenticatedRelay(TOKEN + "/introspect", "r1", () -> "password", false, false, "true"));
        assertFalse(authenticatedRelay(TOKEN, "r2", () -> "password", false, false, "true"));
        assertFalse(authenticatedRelay("realms/r1/protocol/openid-connect/token/x", "r1", () -> "password", false, false, "true"));
        assertFalse(authenticatedRelay(null, "r1", () -> "password", false, false, "true"));
        // other grants
        assertFalse(authenticatedRelay(TOKEN, "r1", () -> "refresh_token", false, false, "true"));
        assertFalse(authenticatedRelay(TOKEN, "r1", () -> "urn:ietf:params:oauth:grant-type:token-exchange", false, false, "true"));
        assertFalse(authenticatedRelay(TOKEN, "r1", () -> null, false, false, "true"));
        // the client
        assertFalse(authenticatedRelay(TOKEN, "r1", () -> "password", true, false, "true"));
        assertFalse(authenticatedRelay(TOKEN, "r1", () -> "password", false, true, "true"));
        assertFalse(authenticatedRelay(TOKEN, "r1", () -> "password", false, false, "TRUE"));
        assertFalse(authenticatedRelay(TOKEN, "r1", () -> "password", false, false, null));
    }

    @Test
    void formReadOnlyAtTheTokenEndpoint() {
        AtomicBoolean read = new AtomicBoolean();
        authenticatedRelay("realms/r1/login-actions/authenticate", "r1", () -> {
            read.set(true);
            return "password";
        }, false, false, "true");
        assertFalse(read.get());
    }

    @Test
    void anUnmarkedConfidentialClientOnThePasswordGrant() {
        assertTrue(unmarkedRelay(TOKEN, "r1", () -> "password", false, false, null));
        assertTrue(unmarkedRelay("/" + TOKEN, "r1", () -> "password", false, false, "false"));
        assertTrue(unmarkedRelay(TOKEN, "r1", () -> "password", false, false, "TRUE"));
        // marked: a relay, not an unmarked one
        assertFalse(unmarkedRelay(TOKEN, "r1", () -> "password", false, false, "true"));
        // a public client never authenticates; a bearer-only one is refused at the token endpoint
        assertFalse(unmarkedRelay(TOKEN, "r1", () -> "password", true, false, null));
        assertFalse(unmarkedRelay(TOKEN, "r1", () -> "password", false, true, null));
        // the browser flow and other paths
        assertFalse(unmarkedRelay("realms/r1/login-actions/authenticate", "r1", () -> "password", false, false, null));
        assertFalse(unmarkedRelay(TOKEN, "r2", () -> "password", false, false, null));
        assertFalse(unmarkedRelay(null, "r1", () -> "password", false, false, null));
        // other grants
        assertFalse(unmarkedRelay(TOKEN, "r1", () -> "client_credentials", false, false, null));
        assertFalse(unmarkedRelay(TOKEN, "r1", () -> null, false, false, null));
    }

    @Test
    void adminRestPaths() {
        assertTrue(adminRequest("/admin/realms/r1/attack-detection/brute-force/users/u1"));
        assertTrue(adminRequest("admin/realms/r1/users/u1"));
        assertFalse(adminRequest("realms/r1/protocol/openid-connect/token"));
        assertFalse(adminRequest("/administrator"));
        assertFalse(adminRequest("realms/admin/x"));
        assertFalse(adminRequest(null));
    }
}
