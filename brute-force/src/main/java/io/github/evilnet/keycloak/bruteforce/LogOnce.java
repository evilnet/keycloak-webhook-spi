package io.github.evilnet.keycloak.bruteforce;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Remembers which keys have been logged, so a message is logged once per key. Bounded: once
 * {@code max} keys are remembered (a few more if callers race) it stops adding, and a new key is
 * not logged at all.
 */
final class LogOnce {
    private final Set<String> seen = ConcurrentHashMap.newKeySet();
    private final int max;

    LogOnce(int max) {
        this.max = max;
    }

    /** Whether this is the first time for {@code key} (and there was room to remember it). */
    boolean first(String key) {
        if (seen.contains(key) || seen.size() >= max) {
            return false;
        }
        return seen.add(key);
    }
}
