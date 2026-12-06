package io.github.evilnet.keycloak.irc.scram;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;
import org.junit.jupiter.api.Test;

class ScramVerifierTest {

    private static byte[] b64(String s) {
        return Base64.getDecoder().decode(s);
    }

    private static String enc(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    @Test void rfc7677Vector() {   // password "pencil", salt W22ZaJ0SNY7soEsUEjb6gQ==, 4096
        ScramVerifier v = ScramVerifier.derive("pencil", b64("W22ZaJ0SNY7soEsUEjb6gQ=="), 4096);
        assertEquals("WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=", enc(v.storedKey()));
        assertEquals("wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=", enc(v.serverKey()));
    }

    @Test void randomUsesLockstepParameters() {
        ScramVerifier v = ScramVerifier.deriveRandom("x");
        assertEquals(16, v.salt().length);
        assertEquals(4096, v.iterations());
    }

    private static ScramVerifier shaped(int salt, int iterations, int storedKey, int serverKey) {
        return new ScramVerifier(new byte[salt], iterations, new byte[storedKey], new byte[serverKey]);
    }

    @Test void whatTheJarDerivesIsWellFormed() {
        assertTrue(ScramVerifier.deriveRandom("x").wellFormed());
    }

    @Test void wellFormedAtItsLimits() {
        assertTrue(shaped(8, 4096, 32, 32).wellFormed());
        assertTrue(shaped(128, 10_000_000, 32, 32).wellFormed());
    }

    @Test void notWellFormedOutsideThem() {
        assertFalse(shaped(7, 4096, 32, 32).wellFormed());
        assertFalse(shaped(129, 4096, 32, 32).wellFormed());
        assertFalse(shaped(16, 4095, 32, 32).wellFormed());
        assertFalse(shaped(16, 10_000_001, 32, 32).wellFormed());
        assertFalse(shaped(16, 4096, 31, 32).wellFormed());
        assertFalse(shaped(16, 4096, 32, 33).wellFormed());
        assertFalse(new ScramVerifier(null, 4096, new byte[32], new byte[32]).wellFormed());
    }
}
