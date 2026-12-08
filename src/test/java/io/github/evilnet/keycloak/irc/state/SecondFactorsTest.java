package io.github.evilnet.keycloak.irc.state;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

class SecondFactorsTest {

    @Test
    void otpAndWebauthnCredentialsAreSecondFactorsNamedOnceInAStableOrder() {
        assertEquals(List.of("otp", "webauthn"),
                SecondFactors.among(Stream.of("password", "webauthn", "otp", "irc-scram-sha256", "otp", "webauthn")));
    }

    @Test
    void aPasswordAloneAndAPasswordlessPasskeyAreNotSecondFactors() {
        assertEquals(List.of(), SecondFactors.among(Stream.of("password", "irc-scram-sha256")));
        // A passkey for passwordless login replaces the password in the browser; it is not a factor due after one.
        assertEquals(List.of(), SecondFactors.among(Stream.of("password", "webauthn-passwordless", "recovery-authn-codes")));
    }

    @Test
    void aFactorTheLoginFlowCheckedIsNoLongerDue() {
        assertEquals(List.of(), SecondFactors.due(List.of("otp"), true));
        assertEquals(List.of("otp"), SecondFactors.due(List.of("otp"), false));
    }

    @Test
    void aSecurityKeyCannotBeCheckedByAPasswordLoginSoItStaysDue() {
        assertEquals(List.of("webauthn"), SecondFactors.due(List.of("otp", "webauthn"), true));
        assertEquals(List.of("otp", "webauthn"), SecondFactors.due(List.of("otp", "webauthn"), false));
    }
}
