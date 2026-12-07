package io.github.evilnet.keycloak.bruteforce;

import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A fixed set of locks picked by the hash of a key, so that a record's read-modify-write runs
 * one at a time on this node. Two keys may share a lock; that only serialises them more.
 */
final class KeyLocks {
    private final Lock[] stripes;

    KeyLocks(int count) {
        stripes = new Lock[count];
        for (int i = 0; i < count; i++) {
            stripes[i] = new ReentrantLock();
        }
    }

    Lock of(String key) {
        return stripes[Math.floorMod(key.hashCode(), stripes.length)];
    }
}
