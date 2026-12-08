package io.github.evilnet.keycloak.irc.scram;

import io.github.evilnet.keycloak.shim.policy.ShimPasswordPolicyProvider;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * A SCRAM-SHA-256 verifier (RFC 5802 / RFC 7677): the salt and iteration count the
 * client needs, plus the StoredKey and ServerKey the server verifies against.
 *
 * <p>{@link #deriveRandom} uses SHA-256 and a 16-byte salt.  The iteration count is the realm's
 * ({@code scramSha256(n)} in the password policy, {@value #ITERATIONS} by default); an IRC server
 * reads each user's count from the endpoint, so the count is free to differ from the one
 * {@code nefarious/ircd/kc/kc_cred_derive.c} uses for the verifiers it derives itself.</p>
 */
public record ScramVerifier(byte[] salt, int iterations, byte[] storedKey, byte[] serverKey) {

    /** The count used when the realm's password policy names none. */
    public static final int ITERATIONS = ShimPasswordPolicyProvider.DEFAULT_ITERATIONS;
    public static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;   // SHA-256 output

    /** RFC 7677's minimum for SCRAM-SHA-256. */
    public static final int MIN_ITERATIONS = ShimPasswordPolicyProvider.MIN_ITERATIONS;
    /** Far above any count worth using; a client computes that many HMACs at each login. */
    public static final int MAX_ITERATIONS = ShimPasswordPolicyProvider.MAX_ITERATIONS;
    public static final int MIN_SALT_LENGTH = 8;
    public static final int MAX_SALT_LENGTH = 128;

    private static final SecureRandom RANDOM = new SecureRandom();

    /** SaltedPassword = PBKDF2(password, salt, i); StoredKey = H(HMAC(SP, "Client Key")); ServerKey = HMAC(SP, "Server Key"). */
    public static ScramVerifier derive(String password, byte[] salt, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, HASH_LENGTH * 8);
        try {
            byte[] salted = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            byte[] clientKey = hmac(salted, "Client Key");
            byte[] storedKey = MessageDigest.getInstance("SHA-256").digest(clientKey);
            byte[] serverKey = hmac(salted, "Server Key");
            return new ScramVerifier(salt.clone(), iterations, storedKey, serverKey);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SCRAM derivation unavailable", e);
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * True for a verifier a server may hand to a client and check a proof against: both keys are SHA-256
     * outputs, the salt is {@value #MIN_SALT_LENGTH} to {@value #MAX_SALT_LENGTH} bytes and the iteration
     * count is {@value #MIN_ITERATIONS} to {@value #MAX_ITERATIONS}.
     */
    public boolean wellFormed() {
        return salt != null && salt.length >= MIN_SALT_LENGTH && salt.length <= MAX_SALT_LENGTH
                && iterations >= MIN_ITERATIONS && iterations <= MAX_ITERATIONS
                && storedKey != null && storedKey.length == HASH_LENGTH
                && serverKey != null && serverKey.length == HASH_LENGTH;
    }

    public static ScramVerifier deriveRandom(String password) {
        return deriveRandom(password, ITERATIONS);
    }

    public static ScramVerifier deriveRandom(String password, int iterations) {
        byte[] salt = new byte[SALT_LENGTH];
        RANDOM.nextBytes(salt);
        return derive(password, salt, iterations);
    }

    private static byte[] hmac(byte[] key, String data) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }
}
