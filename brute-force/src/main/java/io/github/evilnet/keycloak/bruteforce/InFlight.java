package io.github.evilnet.keycloak.bruteforce;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The same-moment guard (spec §4.6): one login at a time per key on this node. Which keys an
 * attempt takes is {@link Rules#slotKeys}. Bounded like Keycloak's own map: past {@code max}
 * entries the oldest is dropped.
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

    /**
     * Takes every key for {@code owner}, never waiting. Returns the keys this call took (not those
     * the owner already held), or {@code null} when one is busy: then the keys this call took are
     * given back, so a refused attempt holds nothing it did not hold before.
     */
    List<String> enterAll(List<String> keys, String owner) {
        List<String> taken = new ArrayList<>(keys.size());
        for (String key : keys) {
            switch (enter(key, owner)) {
                case TAKEN -> taken.add(key);
                case HELD -> {
                }
                case BUSY -> {
                    releaseAll(taken, owner);
                    return null;
                }
            }
        }
        return taken;
    }

    /** Releases each key that {@code owner} still holds. */
    void releaseAll(List<String> keys, String owner) {
        for (String key : keys) {
            release(key, owner);
        }
    }
}
