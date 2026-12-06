package io.github.evilnet.keycloak.webhook;

import io.github.evilnet.keycloak.shim.policy.ScramPolicyHook;
import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;

/**
 * Generates SCRAM-SHA-256 credentials when a password is set under the
 * {@code scramSha256} password policy.
 *
 * <p>The policy itself (the name a realm's password policy carries) is the
 * shim jar's; it hands each password set to this class, its
 * {@link ScramPolicyHook}.  So a realm stays loadable while this jar is out,
 * and passwords set meanwhile get no SCRAM credentials.</p>
 *
 * <p>This hooks into the password validation flow to generate
 * SCRAM credentials when passwords are set through Keycloak's UI/API.
 * Unlike CredentialProvider, password policies only run during interactive
 * password changes, NOT during Admin API credential imports with pre-hashed
 * values. This makes it safe to use alongside externally-imported PBKDF2
 * credentials.</p>
 *
 * <p>The generated SCRAM credentials are stored in user attributes:</p>
 * <ul>
 *   <li>scram_sha256_salt - Base64-encoded salt</li>
 *   <li>scram_sha256_iterations - Iteration count (4096)</li>
 *   <li>scram_sha256_stored_key - Base64-encoded StoredKey</li>
 *   <li>scram_sha256_server_key - Base64-encoded ServerKey</li>
 * </ul>
 *
 * <p>These attributes are consumed by the Nefarious ircd's SASL
 * SCRAM-SHA-256 path; the derivation parameters (SHA-256, 4096
 * iterations, 16-byte salt) are in lockstep with
 * {@code nefarious/ircd/kc/kc_cred_derive.c} — change one, change both.</p>
 */
public class ScramPasswordPolicyProvider implements ScramPolicyHook {

    private static final Logger LOG = Logger.getLogger(ScramPasswordPolicyProvider.class);

    // SCRAM-SHA-256 parameters (RFC 7677)
    private static final int SCRAM_ITERATIONS = 4096;
    private static final int SALT_LENGTH = 16;  // 128 bits
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final int HASH_LENGTH = 32;  // SHA-256 output

    // User attribute names (same as ScramCredentialProvider for compatibility)
    public static final String ATTR_SCRAM_SALT = "scram_sha256_salt";
    public static final String ATTR_SCRAM_ITERATIONS = "scram_sha256_iterations";
    public static final String ATTR_SCRAM_STORED_KEY = "scram_sha256_stored_key";
    public static final String ATTR_SCRAM_SERVER_KEY = "scram_sha256_server_key";

    private final KeycloakSession session;

    public ScramPasswordPolicyProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public void passwordSet(RealmModel realm, UserModel user, String password) {
        if (user == null || password == null || password.isEmpty()) {
            return;
        }

        try {
            generateAndStoreScram(user, password);
            LOG.infof("Generated SCRAM-SHA-256 credentials for user %s", user.getUsername());
        } catch (Exception e) {
            // Don't fail the password change - SCRAM is optional enhancement
            LOG.warnf("Failed to generate SCRAM credentials for user %s: %s",
                user.getUsername(), e.getMessage());
        }
    }

    @Override
    public void close() {
        // Nothing to close
    }

    /**
     * Generate SCRAM credentials and store in user attributes.
     */
    private void generateAndStoreScram(UserModel user, String password) throws Exception {
        // Generate random salt
        byte[] salt = new byte[SALT_LENGTH];
        new SecureRandom().nextBytes(salt);

        // Derive SaltedPassword using PBKDF2
        byte[] saltedPassword = pbkdf2(password, salt, SCRAM_ITERATIONS, HASH_LENGTH);

        // Compute ClientKey and StoredKey
        byte[] clientKey = hmacSha256(saltedPassword, "Client Key".getBytes(StandardCharsets.UTF_8));
        byte[] storedKey = sha256(clientKey);

        // Compute ServerKey
        byte[] serverKey = hmacSha256(saltedPassword, "Server Key".getBytes(StandardCharsets.UTF_8));

        // Store in user attributes
        user.setSingleAttribute(ATTR_SCRAM_SALT, Base64.getEncoder().encodeToString(salt));
        user.setSingleAttribute(ATTR_SCRAM_ITERATIONS, String.valueOf(SCRAM_ITERATIONS));
        user.setSingleAttribute(ATTR_SCRAM_STORED_KEY, Base64.getEncoder().encodeToString(storedKey));
        user.setSingleAttribute(ATTR_SCRAM_SERVER_KEY, Base64.getEncoder().encodeToString(serverKey));
    }

    /**
     * PBKDF2 key derivation.
     */
    private byte[] pbkdf2(String password, byte[] salt, int iterations, int keyLength)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        PBEKeySpec spec = new PBEKeySpec(
            password.toCharArray(),
            salt,
            iterations,
            keyLength * 8  // bits
        );
        SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
        return factory.generateSecret(spec).getEncoded();
    }

    /**
     * HMAC-SHA-256.
     */
    private byte[] hmacSha256(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance(HMAC_ALGORITHM);
        mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
        return mac.doFinal(data);
    }

    /**
     * SHA-256 hash.
     */
    private byte[] sha256(byte[] data) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(data);
    }
}
