package io.github.evilnet.keycloak.bruteforce;

/**
 * Keycloak 26.8.2's {@code DefaultBruteForceProtector.failure()} (permanent lockout and the
 * second-factor counter set aside) on plain values, and a fixed-window counter. No setting value
 * throws.
 */
public final class LockoutMath {
    private LockoutMath() {
    }

    public static Counter fail(Counter c, LockSettings s, long nowMillis) {
        long last = c.lastFailureMillis();
        long delta = last > 0 ? nowMillis - last : 0;
        int n = (delta > s.maxDeltaTimeSeconds() * 1000L) ? 0 : c.failures();
        n = n + 1;
        long wait;
        if (s.multiple()) {
            wait = s.failureFactor() > 0 ? (long) s.waitIncrementSeconds() * (n / s.failureFactor()) : 0;
        } else {
            wait = (long) s.waitIncrementSeconds() * (1L + n - s.failureFactor());
        }
        boolean quick = wait <= 0 && last > 0 && delta < s.quickLoginCheckMillis();
        if (quick) {
            wait = s.minimumQuickLoginWaitSeconds();
        }
        long notBefore = c.notBeforeSeconds();
        if (wait > 0) {
            wait = Math.max(0, Math.min((long) s.maxFailureWaitSeconds(), wait));
            notBefore = nowMillis / 1000 + wait;
        }
        return new Counter(n, nowMillis, notBefore);
    }

    private static boolean ended(Window w, long windowSeconds, long nowMillis) {
        return nowMillis >= w.startMillis() + windowSeconds * 1000L;
    }

    public static Window failWindow(Window w, long windowSeconds, long nowMillis) {
        if (w.failures() == 0 || ended(w, windowSeconds, nowMillis)) {
            return new Window(1, nowMillis);
        }
        return new Window(w.failures() + 1, w.startMillis());
    }

    public static boolean windowLocked(Window w, int limit, long windowSeconds, long nowMillis) {
        if (limit <= 0 || ended(w, windowSeconds, nowMillis)) {
            return false;
        }
        return w.failures() >= limit;
    }
}
