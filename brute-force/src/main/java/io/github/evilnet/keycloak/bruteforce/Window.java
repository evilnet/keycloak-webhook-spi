package io.github.evilnet.keycloak.bruteforce;

/** A fixed window of failures: it starts at the first failure. */
public record Window(int failures, long startMillis) {
}
