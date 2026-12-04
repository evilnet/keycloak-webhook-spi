package net.afternet.keycloak.bruteforce;

/**
 * Per user: the generation a pair lock must carry to count, and the second at which the latest
 * pair lock ends.
 */
public record Index(String generation, long pairLockedUntilSeconds) {
}
