package io.github.evilnet.keycloak.bruteforce;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.jboss.logging.Logger;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;

/**
 * The slots a request holds, kept on the session its check runs in until that session's
 * transaction ends, whichever way.
 */
final class RequestSlots {

    private static final String ATTRIBUTE = RequestSlots.class.getName();
    private static final Logger log = Logger.getLogger(RequestSlots.class);

    private static final class Holding {
        final List<SlotLocks.Held> held = new ArrayList<>();
        final Set<String> keys = new HashSet<>();
        final List<Runnable> onRollback = new ArrayList<>();
        /** The session's transaction has ended and the release has run: nothing more may be kept here. */
        boolean ended;
    }

    private RequestSlots() {
    }

    /** The slots this session's request holds. */
    static Set<String> heldBy(KeycloakSession session) {
        Holding holding = (Holding) session.getAttribute(ATTRIBUTE);
        return holding == null ? Set.of() : Set.copyOf(holding.keys);
    }

    /**
     * Keeps the slots until the session's transaction ends. False, with the slots given back, when
     * they cannot be kept: Keycloak refuses to enlist once a commit has begun, and a slot that
     * nothing would release would block the next logins for it.
     */
    static boolean hold(KeycloakSession session, SlotLocks locks, SlotLocks.Held taken) {
        try {
            Holding holding = (Holding) session.getAttribute(ATTRIBUTE);
            if (holding == null || holding.ended) {
                // None yet, or one whose release has run already (slots added to it would never be released).
                Holding fresh = new Holding();
                session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
                    @Override
                    protected void commitImpl() {
                        fresh.ended = true;
                        releaseAll(locks, fresh);
                    }

                    @Override
                    protected void rollbackImpl() {
                        try {
                            for (Runnable job : fresh.onRollback) {
                                try {
                                    job.run();
                                } catch (RuntimeException | LinkageError e) {
                                    log.errorf(e, "irc-brute-force: a job for a rolled-back request failed");
                                }
                            }
                        } finally {
                            fresh.ended = true;
                            releaseAll(locks, fresh);
                        }
                    }
                });
                session.setAttribute(ATTRIBUTE, fresh);
                holding = fresh;
            }
            holding.held.add(taken);
            holding.keys.addAll(taken.keys());
            return true;
        } catch (RuntimeException | LinkageError e) {
            locks.release(taken);
            return false;
        }
    }

    /**
     * Has {@code job} run if the session's transaction rolls back, before the slots are given back:
     * whoever waits for one of them finds what the job wrote. False, with nothing kept, when the
     * request holds nothing that ends with it or its transaction has ended already.
     */
    static boolean onRollback(KeycloakSession session, Runnable job) {
        Holding holding = (Holding) session.getAttribute(ATTRIBUTE);
        if (holding == null || holding.ended) {
            return false;   // nothing held, or the transaction has ended: a job kept here would never run
        }
        holding.onRollback.add(job);
        return true;
    }

    /** Gives back what one check took, leaving what earlier checks of the request hold. */
    static void giveBack(KeycloakSession session, SlotLocks locks, SlotLocks.Held taken) {
        Holding holding = (Holding) session.getAttribute(ATTRIBUTE);
        if (holding != null) {
            holding.held.remove(taken);
            holding.keys.removeAll(taken.keys());
        }
        locks.release(taken);
    }

    private static void releaseAll(SlotLocks locks, Holding holding) {
        for (SlotLocks.Held held : holding.held) {
            locks.release(held);
        }
        holding.held.clear();
        holding.keys.clear();
    }
}
