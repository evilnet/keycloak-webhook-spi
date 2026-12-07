package io.github.evilnet.keycloak.bruteforce;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * One login attempt at a time per slot, on this node: a second attempt waits for the first to end.
 *
 * <p>Between the check that lets an attempt through and the count of its failure, a second attempt
 * for the same slot would read the same, not yet updated, records; a burst could all pass the check
 * before any failure is counted. So an attempt holds its slots (see {@link Rules#slotKeys}) from the
 * check until its request ends. A second attempt waits its turn, as Keycloak's own protector makes
 * it since 26.8, up to a limit; one that has waited that long is refused and counted as nothing.</p>
 *
 * <p>The table holds an entry only while somebody holds or waits for the slot, so it needs no size
 * limit and never drops a slot that is in use. Slots are taken in one order whatever order they are
 * named in, so two attempts cannot each hold what the other waits for.</p>
 */
final class SlotLocks {

    /** The slots one attempt holds. */
    static final class Held {
        private final List<String> keys;
        private boolean released;

        private Held(List<String> keys) {
            this.keys = keys;
        }

        List<String> keys() {
            return keys;
        }
    }

    private static final class Slot {
        final Semaphore semaphore = new Semaphore(1);
        int users;   // holders and waiters; guarded by the map's per-key atomic compute
    }

    private final ConcurrentMap<String, Slot> slots = new ConcurrentHashMap<>();

    /** Takes every slot named, waiting up to {@code waitMillis} in all; null, holding nothing, if that was not enough. */
    Held acquire(List<String> keys, long waitMillis) {
        List<String> ordered = keys.stream().distinct().sorted().toList();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitMillis);
        List<String> taken = new ArrayList<>(ordered.size());
        for (String key : ordered) {
            Slot slot = slots.compute(key, (k, existing) -> {
                Slot s = existing == null ? new Slot() : existing;
                s.users++;
                return s;
            });
            boolean acquired;
            try {
                acquired = slot.semaphore.tryAcquire(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                acquired = false;
            }
            if (!acquired) {
                leave(key, false);
                for (String held : taken) {
                    leave(held, true);
                }
                return null;
            }
            taken.add(key);
        }
        return new Held(List.copyOf(taken));
    }

    /** Gives the slots back; a second call does nothing. */
    void release(Held held) {
        synchronized (held) {
            if (held.released) {
                return;
            }
            held.released = true;
        }
        for (String key : held.keys) {
            leave(key, true);
        }
    }

    private void leave(String key, boolean holding) {
        slots.compute(key, (k, slot) -> {
            if (slot == null) {
                return null;
            }
            if (holding) {
                slot.semaphore.release();
            }
            return --slot.users == 0 ? null : slot;
        });
    }

    /** How many slots are held or waited for. */
    int size() {
        return slots.size();
    }
}
