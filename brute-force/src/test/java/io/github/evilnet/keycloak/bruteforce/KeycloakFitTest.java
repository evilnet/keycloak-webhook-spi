package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.keycloak.services.managers.BruteForceProtector;

class KeycloakFitTest {

    /** Stands for a Keycloak whose provider interface has a method the module was not built with. */
    interface OlderSpi {
        void failedLogin(String realm, String user);

        boolean isTemporarilyDisabled(String realm, String user);

        default void somethingWithABody() {
        }
    }

    /** Built against a newer interface: it has the two-argument check, but another failedLogin. */
    static class Built implements Runnable {
        public void failedLogin(String realm, String user, String categories) {
        }

        public boolean isTemporarilyDisabled(String realm, String user) {
            return false;
        }

        @Override
        public void run() {
        }
    }

    @Test
    void theModuleFitsTheKeycloakItIsBuiltAgainst() {
        assertEquals(List.of(), KeycloakFit.problems());
    }

    @Test
    void anInterfaceMethodTheModuleDoesNotImplementIsNamed() {
        List<String> problems = KeycloakFit.unimplemented(OlderSpi.class, Built.class);
        assertEquals(1, problems.size(), problems.toString());
        assertTrue(problems.get(0).contains("failedLogin(String, String)"), problems.get(0));
        assertTrue(problems.get(0).contains("OlderSpi"), problems.get(0));
    }

    @Test
    void aMethodWithABodyInTheInterfaceNeedsNoImplementation() {
        assertTrue(KeycloakFit.unimplemented(OlderSpi.class, Built.class).stream().noneMatch(p -> p.contains("somethingWithABody")));
    }

    @Test
    void aKeycloakMethodTheModuleCallsThatIsNotThereIsNamed() {
        assertEquals(List.of(), KeycloakFit.missing(String.class, "length"));
        List<String> problems = KeycloakFit.missing(String.class, "noSuchMethodInThisVersion", int.class);
        assertEquals(1, problems.size());
        assertTrue(problems.get(0).contains("String.noSuchMethodInThisVersion(int)"), problems.get(0));
    }

    @Test
    void aMisfitStopsTheStartWithTheVersionAndTheProblemNamed() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> KeycloakFit.require("26.4.7", List.of("BruteForceProtector.failedLogin(...) is not implemented")));
        assertTrue(e.getMessage().contains("26.4.7"), e.getMessage());
        assertTrue(e.getMessage().contains("failedLogin"), e.getMessage());
        assertTrue(e.getMessage().contains("irc-brute-force"), e.getMessage());
        KeycloakFit.require("26.8.2", List.of());   // nothing wrong: nothing thrown
    }

    @Test
    void theRealInterfaceIsFullyImplemented() {
        assertEquals(List.of(), KeycloakFit.unimplemented(BruteForceProtector.class, IrcBruteForceProtector.class));
    }
}
