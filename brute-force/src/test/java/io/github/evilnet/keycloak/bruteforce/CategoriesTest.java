package io.github.evilnet.keycloak.bruteforce;

import static io.github.evilnet.keycloak.bruteforce.Categories.countsFailure;
import static io.github.evilnet.keycloak.bruteforce.Categories.countsSuccess;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import org.junit.jupiter.api.Test;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.models.credential.RecoveryAuthnCodesCredentialModel;
import org.keycloak.services.managers.DefaultBruteForceProtector;

class CategoriesTest {
    @Test void failureWithoutCategoriesCounts() {
        assertTrue(countsFailure(null));
    }

    @Test void failureWithNoCountedTypeIsIgnored() {
        assertFalse(countsFailure(Set.of()));
        assertFalse(countsFailure(Set.of("webauthn")));
    }

    @Test void failureWithACountedTypeCounts() {
        assertTrue(countsFailure(Set.of("password")));
        assertTrue(countsFailure(Set.of("otp")));
        assertTrue(countsFailure(Set.of("recovery-authn-codes")));
        assertTrue(countsFailure(Set.of("webauthn", "otp")));
    }

    @Test void successWithoutACountedTypeIsIgnored() {
        assertFalse(countsSuccess(null));
        assertFalse(countsSuccess(Set.of()));
        assertFalse(countsSuccess(Set.of("webauthn")));
    }

    @Test void successWithACountedTypeCounts() {
        assertTrue(countsSuccess(Set.of("password")));
        assertTrue(countsSuccess(Set.of("password", "otp")));
    }

    /** The three strings are Keycloak's credential types, and the set is the one its own protector counts. */
    @Test void theTypesAreKeycloaksOwn() {
        assertEquals("password", PasswordCredentialModel.TYPE);
        assertEquals("otp", OTPCredentialModel.TYPE);
        assertEquals("recovery-authn-codes", RecoveryAuthnCodesCredentialModel.TYPE);
        assertEquals(Set.of(PasswordCredentialModel.TYPE, OTPCredentialModel.TYPE, RecoveryAuthnCodesCredentialModel.TYPE),
                Categories.COUNTED);
        assertEquals(DefaultBruteForceProtector.ALLOWED_AUTHENTICATION_CATEGORIES, Categories.COUNTED);
    }
}
