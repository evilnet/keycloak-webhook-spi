package io.github.evilnet.keycloak.bruteforce;

/** A realm's brute-force settings, as plain values. {@code multiple} is the inverse of Keycloak's "linear" wait. */
public record LockSettings(int failureFactor, int waitIncrementSeconds, int maxFailureWaitSeconds,
        long quickLoginCheckMillis, int minimumQuickLoginWaitSeconds, int maxDeltaTimeSeconds,
        boolean multiple) {
    /**
     * The settings for the pool (all strangers of one user together): the failure factor multiplied
     * by {@code factor}, and no quick-login rule. The pool's failures come from many places, so two
     * of them close together say nothing about any one guesser, and with the rule a stranger could
     * hold the pool locked with two requests a minute. Each address keeps the rule on its own count.
     */
    public LockSettings pool(int factor) {
        // A realm may set any int: the product stops at the largest one instead of wrapping.
        long limit = Math.min((long) failureFactor * factor, Integer.MAX_VALUE);
        return new LockSettings((int) limit, waitIncrementSeconds, maxFailureWaitSeconds,
                NEVER_QUICK, 0, maxDeltaTimeSeconds, multiple);
    }

    /** A Quick Login Check no interval is below, whatever the clock does. */
    static final long NEVER_QUICK = Long.MIN_VALUE;
}
