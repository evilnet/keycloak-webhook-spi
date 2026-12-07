package io.github.evilnet.keycloak.bruteforce;

import java.util.Collections;
import java.util.Set;

/**
 * Which login outcomes count at all (spec §4.4), on the credential types Keycloak passes with each
 * outcome: Keycloak 26.8.2's own rule ({@code DefaultBruteForceProtector.failedLogin} and
 * {@code successfulLogin}). Pure: no Keycloak types.
 */
public final class Categories {
    /** Keycloak's password, one-time code and recovery code credential types. */
    static final Set<String> COUNTED = Set.of("password", "otp", "recovery-authn-codes");

    private Categories() {
    }

    /** A failure counts unless Keycloak names its credential types and none of them is counted. */
    public static boolean countsFailure(Set<String> categories) {
        return categories == null || !Collections.disjoint(COUNTED, categories);
    }

    /** A success counts only when Keycloak names its credential types and one of them is counted. */
    public static boolean countsSuccess(Set<String> categories) {
        return categories != null && !Collections.disjoint(COUNTED, categories);
    }
}
