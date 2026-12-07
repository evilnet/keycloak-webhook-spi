package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import org.junit.jupiter.api.Test;

class KeyLocksTest {
    @Test
    void sameKeySameLock() {
        KeyLocks locks = new KeyLocks(256);
        assertSame(locks.of("ircbf:i:r1:u1"), locks.of("ircbf:i:r1:u1"));
    }

    @Test
    void serialisesAReadModifyWrite() throws Exception {
        KeyLocks locks = new KeyLocks(256);
        int[] shared = {0};
        int threads = 8;
        int rounds = 2000;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        for (int t = 0; t < threads; t++) {
            pool.execute(() -> {
                try {
                    start.await();
                } catch (InterruptedException e) {
                    return;
                }
                for (int i = 0; i < rounds; i++) {
                    Lock l = locks.of("k");
                    l.lock();
                    try {
                        int v = shared[0];
                        Thread.yield();
                        shared[0] = v + 1;
                    } finally {
                        l.unlock();
                    }
                }
            });
        }
        start.countDown();
        pool.shutdown();
        pool.awaitTermination(30, TimeUnit.SECONDS);
        assertEquals(threads * rounds, shared[0]);
    }
}
