package net.afternet.keycloak.bruteforce;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The same-moment guard (spec §4.6): one login at a time per key on this node. The key is a
 * (user, source) pair, or the user alone for an unknown source. Bounded like Keycloak's own map:
 * past {@code max} entries the oldest is dropped.
 */
final class InFlight {
    enum Slot {
        /** This thread now holds the slot; it must release it when its request ends. */
        TAKEN,
        /** This thread already held it (asked again in the same request). */
        HELD,
        /** Another thread holds it. */
        BUSY
    }

    private final Map<String, String> holders;

    InFlight(int max) {
        this.holders = Collections.synchronizedMap(new LinkedHashMap<>(100, 0.75f) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
                return size() > max;
            }
        });
    }

    Slot enter(String key, String owner) {
        String holder = holders.putIfAbsent(key, owner);
        if (holder == null) {
            return Slot.TAKEN;
        }
        return holder.equals(owner) ? Slot.HELD : Slot.BUSY;
    }

    /** Releases the slot only if {@code owner} still holds it. */
    void release(String key, String owner) {
        holders.remove(key, owner);
    }
}
