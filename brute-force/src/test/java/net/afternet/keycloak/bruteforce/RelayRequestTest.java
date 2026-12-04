package net.afternet.keycloak.bruteforce;

import static net.afternet.keycloak.bruteforce.RelayRequest.adminRequest;
import static net.afternet.keycloak.bruteforce.RelayRequest.authenticatedRelay;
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
    void adminRestPaths() {
        assertTrue(adminRequest("/admin/realms/r1/attack-detection/brute-force/users/u1"));
        assertTrue(adminRequest("admin/realms/r1/users/u1"));
        assertFalse(adminRequest("realms/r1/protocol/openid-connect/token"));
        assertFalse(adminRequest("/administrator"));
        assertFalse(adminRequest("realms/admin/x"));
        assertFalse(adminRequest(null));
    }
}
