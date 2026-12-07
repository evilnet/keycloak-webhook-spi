package io.github.evilnet.keycloak.bruteforce;

/** A failure count with the time of the last failure and the second until which logins are refused. */
public record Counter(int failures, long lastFailureMillis, long notBeforeSeconds) {
    public static final Counter NONE = new Counter(0, 0, 0);

    public boolean lockedAt(long nowMillis) {
        return nowMillis / 1000 < notBeforeSeconds;
    }
}
