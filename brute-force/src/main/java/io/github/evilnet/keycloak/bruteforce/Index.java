package io.github.evilnet.keycloak.bruteforce;

/**
 * Per user: the generation a pair lock must carry to count, the second at which the latest pair
 * lock ends, and the pool's last failure (milliseconds; 0 = none). The pool keeps its clock here
 * because Keycloak 26.8 drops the per-user record once its {@code lastFailure} is older than the
 * Failure Reset Time, so every failure, familiar ones included, sets that one to keep it.
 */
public record Index(String generation, long pairLockedUntilSeconds, long poolLastFailureMillis) {
}
