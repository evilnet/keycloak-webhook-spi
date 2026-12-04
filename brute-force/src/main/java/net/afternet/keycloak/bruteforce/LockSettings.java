package net.afternet.keycloak.bruteforce;

/** A realm's brute-force settings, as plain values. {@code multiple} is the inverse of Keycloak's "linear" wait. */
public record LockSettings(int failureFactor, int waitIncrementSeconds, int maxFailureWaitSeconds,
        long quickLoginCheckMillis, int minimumQuickLoginWaitSeconds, int maxDeltaTimeSeconds,
        boolean multiple) {
    /** A copy whose failure factor is multiplied by {@code factor} (the pool). */
    public LockSettings times(int factor) {
        return new LockSettings(failureFactor * factor, waitIncrementSeconds, maxFailureWaitSeconds,
                quickLoginCheckMillis, minimumQuickLoginWaitSeconds, maxDeltaTimeSeconds, multiple);
    }
}
