package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.KeycloakTransactionManager;

class RequestSlotsTest {

    /** A session with attributes and a transaction manager that keeps, or refuses, what is enlisted after completion. */
    static final class Request {
        final Map<String, Object> attributes = new HashMap<>();
        final List<KeycloakTransaction> afterCompletion = new ArrayList<>();
        boolean commitHasBegun;
        final KeycloakSession session;

        Request() {
            KeycloakTransactionManager manager = (KeycloakTransactionManager) Proxy.newProxyInstance(
                    KeycloakTransactionManager.class.getClassLoader(), new Class<?>[] {KeycloakTransactionManager.class},
                    (proxy, method, args) -> {
                        if (method.getName().equals("enlistAfterCompletion")) {
                            if (commitHasBegun) {
                                throw new IllegalStateException("Transaction already completed");   // Keycloak 26.7 and later
                            }
                            KeycloakTransaction tx = (KeycloakTransaction) args[0];
                            tx.begin();   // as Keycloak's manager does for a transaction enlisted while it is active
                            afterCompletion.add(tx);
                            return null;
                        }
                        throw new AssertionError("unexpected call: " + method);
                    });
            session = (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                    new Class<?>[] {KeycloakSession.class}, (proxy, method, args) -> switch (method.getName()) {
                        case "getAttribute" -> attributes.get((String) args[0]);
                        case "setAttribute" -> attributes.put((String) args[0], args[1]);
                        case "getTransactionManager" -> manager;
                        default -> throw new AssertionError("unexpected call: " + method);
                    });
        }

        void end(boolean commit) {
            for (KeycloakTransaction tx : afterCompletion) {
                if (commit) {
                    tx.commit();
                } else {
                    tx.rollback();
                }
            }
        }
    }

    private final SlotLocks locks = new SlotLocks();

    private SlotLocks.Held take(String... keys) {
        SlotLocks.Held held = locks.acquire(List.of(keys), 50);
        assertNotNull(held);
        return held;
    }

    @Test
    void slotsAreKeptUntilTheRequestCommits() {
        Request request = new Request();
        assertTrue(RequestSlots.hold(request.session, locks, take("a")));
        assertEquals(Set.of("a"), RequestSlots.heldBy(request.session));
        assertEquals(1, locks.size());
        request.end(true);
        assertEquals(0, locks.size());
        assertEquals(Set.of(), RequestSlots.heldBy(request.session));
    }

    @Test
    void slotsAreGivenBackWhenTheRequestRollsBack() {
        Request request = new Request();
        assertTrue(RequestSlots.hold(request.session, locks, take("a")));
        request.end(false);
        assertEquals(0, locks.size());
    }

    @Test
    void aSecondCheckOfTheSameRequestAddsToWhatIsHeldAndEnlistsNothingMore() {
        Request request = new Request();
        assertTrue(RequestSlots.hold(request.session, locks, take("a")));
        assertTrue(RequestSlots.hold(request.session, locks, take("b")));
        assertEquals(Set.of("a", "b"), RequestSlots.heldBy(request.session));
        assertEquals(1, request.afterCompletion.size());
        request.end(true);
        assertEquals(0, locks.size());
    }

    @Test
    void slotsThatCannotBeKeptAreGivenBackAtOnce() {
        Request request = new Request();
        request.commitHasBegun = true;
        assertFalse(RequestSlots.hold(request.session, locks, take("a")));
        assertEquals(0, locks.size());              // nothing is left for nobody to release
        assertEquals(Set.of(), RequestSlots.heldBy(request.session));
    }

    @Test
    void aRefusedCheckGivesBackOnlyWhatItTook() {
        Request request = new Request();
        SlotLocks.Held earlier = take("pool");
        SlotLocks.Held later = take("source");
        assertTrue(RequestSlots.hold(request.session, locks, earlier));
        assertTrue(RequestSlots.hold(request.session, locks, later));
        RequestSlots.giveBack(request.session, locks, later);
        assertEquals(Set.of("pool"), RequestSlots.heldBy(request.session));   // the earlier check's slot is still needed
        assertEquals(1, locks.size());
        request.end(true);
        assertEquals(0, locks.size());
    }

    @Test
    void twoRequestsKeepTheirSlotsApart() {
        Request one = new Request();
        Request two = new Request();
        assertTrue(RequestSlots.hold(one.session, locks, take("a")));
        assertTrue(RequestSlots.hold(two.session, locks, take("b")));
        one.end(true);
        assertEquals(Set.of(), RequestSlots.heldBy(one.session));
        assertEquals(Set.of("b"), RequestSlots.heldBy(two.session));
        assertEquals(1, locks.size());
        two.end(false);
        assertEquals(0, locks.size());
    }

    @Test
    void rollbackJobRunsWhileTheSlotsAreStillHeld() {
        Request request = new Request();
        assertTrue(RequestSlots.hold(request.session, locks, take("a")));
        List<Integer> heldWhenRun = new ArrayList<>();
        assertTrue(RequestSlots.onRollback(request.session, () -> heldWhenRun.add(locks.size())));
        request.end(false);
        assertEquals(List.of(1), heldWhenRun);
        assertEquals(0, locks.size());
    }

    @Test
    void rollbackJobDoesNotRunOnCommit() {
        Request request = new Request();
        assertTrue(RequestSlots.hold(request.session, locks, take("a")));
        List<Integer> ran = new ArrayList<>();
        assertTrue(RequestSlots.onRollback(request.session, () -> ran.add(1)));
        request.end(true);
        assertEquals(List.of(), ran);
        assertEquals(0, locks.size());
    }

    @Test
    void failingRollbackJobStillGivesTheSlotsBack() {
        Request request = new Request();
        assertTrue(RequestSlots.hold(request.session, locks, take("a")));
        assertTrue(RequestSlots.onRollback(request.session, () -> {
            throw new IllegalStateException("job failed");
        }));
        request.end(false);
        assertEquals(0, locks.size());
    }

    @Test
    void requestThatHoldsNothingTakesNoRollbackJob() {
        Request request = new Request();
        assertFalse(RequestSlots.onRollback(request.session, () -> { }));
        assertEquals(0, request.afterCompletion.size());
    }

    /** A job queued after the request's end would never run: the caller must be told to do it itself. */
    @Test
    void rollbackJobIsNotTakenOnceTheRequestHasEnded() {
        Request request = new Request();
        assertTrue(RequestSlots.hold(request.session, locks, take("a")));
        request.end(true);
        request.commitHasBegun = true;
        assertFalse(RequestSlots.onRollback(request.session, () -> { }));
    }

    /** Slots added to a holding whose release has already run would never be released. */
    @Test
    void slotsTakenAfterTheRequestEndedAreGivenBackAtOnce() {
        Request request = new Request();
        assertTrue(RequestSlots.hold(request.session, locks, take("a")));
        request.end(false);
        request.commitHasBegun = true;
        assertFalse(RequestSlots.hold(request.session, locks, take("b")));
        assertEquals(0, locks.size());
        assertEquals(Set.of(), RequestSlots.heldBy(request.session));
    }
}
