package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class SlotLocksTest {

    private static final long LONG = 5_000;
    private static final long SHORT = 50;

    @Test
    void aFreeSlotIsTakenAtOnceAndGoneFromTheTableWhenReleased() {
        SlotLocks locks = new SlotLocks();
        SlotLocks.Held held = locks.acquire(List.of("a"), LONG);
        assertNotNull(held);
        assertEquals(1, locks.size());
        locks.release(held);
        assertEquals(0, locks.size());   // nothing is kept for a key nobody holds or waits for
    }

    @Test
    void aSecondAttemptWaitsForTheFirstToEndThenGoesOn() throws Exception {
        SlotLocks locks = new SlotLocks();
        SlotLocks.Held first = locks.acquire(List.of("user"), LONG);
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            CountDownLatch started = new CountDownLatch(1);
            Future<SlotLocks.Held> second = pool.submit(() -> {
                started.countDown();
                return locks.acquire(List.of("user"), LONG);
            });
            assertTrue(started.await(2, TimeUnit.SECONDS));
            Thread.sleep(100);
            assertFalse(second.isDone());           // it waits; it is not refused
            locks.release(first);
            SlotLocks.Held held = second.get(2, TimeUnit.SECONDS);
            assertNotNull(held);
            locks.release(held);
            assertEquals(0, locks.size());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void anAttemptThatWaitedTooLongGetsNothingAndHoldsNothing() {
        SlotLocks locks = new SlotLocks();
        SlotLocks.Held first = locks.acquire(List.of("user"), LONG);
        long before = System.nanoTime();
        assertNull(locks.acquire(List.of("user"), SHORT));
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - before) >= SHORT);
        assertEquals(1, locks.size());              // only the first holder is left in the table
        locks.release(first);
        assertEquals(0, locks.size());
    }

    @Test
    void severalSlotsAreTakenTogetherOrNotAtAll() {
        SlotLocks locks = new SlotLocks();
        SlotLocks.Held source = locks.acquire(List.of("source"), LONG);
        assertNull(locks.acquire(List.of("pool", "source"), SHORT));   // "pool" was free, "source" was not
        SlotLocks.Held pool = locks.acquire(List.of("pool"), SHORT);   // so "pool" must not have stayed held
        assertNotNull(pool);
        locks.release(pool);
        locks.release(source);
        assertEquals(0, locks.size());
    }

    @Test
    void twoAttemptsNamingTheSameSlotsInOppositeOrderDoNotDeadlock() throws Exception {
        SlotLocks locks = new SlotLocks();
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            AtomicInteger done = new AtomicInteger();
            List<Future<?>> runs = new ArrayList<>();
            for (List<String> keys : List.of(List.of("a", "b"), List.of("b", "a"))) {
                runs.add(pool.submit(() -> {
                    for (int i = 0; i < 500; i++) {
                        SlotLocks.Held held = locks.acquire(keys, LONG);
                        assertNotNull(held);
                        locks.release(held);
                    }
                    done.incrementAndGet();
                }));
            }
            for (Future<?> run : runs) {
                run.get(20, TimeUnit.SECONDS);
            }
            assertEquals(2, done.get());
            assertEquals(0, locks.size());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void manyMoreSlotsThanAnyCapAreAllHeldAtOnce() {
        // The table has no size limit to push a live slot out: 5000 attempts in progress stay 5000.
        SlotLocks locks = new SlotLocks();
        List<SlotLocks.Held> held = new ArrayList<>();
        for (int i = 0; i < 5000; i++) {
            held.add(locks.acquire(List.of("user-" + i), SHORT));
        }
        assertEquals(5000, locks.size());
        assertNull(locks.acquire(List.of("user-0"), SHORT));   // the oldest is still held
        held.forEach(locks::release);
        assertEquals(0, locks.size());
    }

    @Test
    void releasingTwiceIsHarmless() {
        SlotLocks locks = new SlotLocks();
        SlotLocks.Held held = locks.acquire(List.of("a"), LONG);
        locks.release(held);
        locks.release(held);
        SlotLocks.Held again = locks.acquire(List.of("a"), SHORT);
        assertNotNull(again);
        assertNull(locks.acquire(List.of("a"), SHORT));   // one permit, not two
        locks.release(again);
    }
}
