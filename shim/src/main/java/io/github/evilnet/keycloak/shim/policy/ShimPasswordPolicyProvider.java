package io.github.evilnet.keycloak.shim.policy;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.policy.PasswordPolicyConfigException;
import org.keycloak.policy.PasswordPolicyProvider;
import org.keycloak.policy.PolicyError;

/**
 * The {@code scramSha256} password policy, as a realm's policy names it.
 *
 * <p>Keycloak parses a realm's password policy whenever it loads the realm, and a policy that
 * names a provider it has not loaded makes the realm unusable: every request to it fails.  So the
 * name lives here, in the jar that changes least.  This policy never refuses a password.  It hands
 * each password set to the larger jar when that is loaded ({@link ScramPolicyHook}), and does
 * nothing when it is not, or when it fails.</p>
 */
public class ShimPasswordPolicyProvider implements PasswordPolicyProvider {

    private static final Logger LOG = Logger.getLogger(ShimPasswordPolicyProvider.class);

    public static final String ID = "scramSha256";
    /** The iteration count of the SCRAM verifiers when the policy names none, and the range it accepts. */
    public static final int DEFAULT_ITERATIONS = 4096;
    public static final int MIN_ITERATIONS = 4096;
    public static final int MAX_ITERATIONS = 10_000_000;

    private final KeycloakSession session;

    public ShimPasswordPolicyProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public PolicyError validate(RealmModel realm, UserModel user, String password) {
        try {
            ScramPolicyHook hook = session.getProvider(ScramPolicyHook.class, ScramPolicyHook.MODULE);
            if (hook == null) {
                LOG.warn("scramSha256: the jar that makes SCRAM verifiers is not loaded; this password gets none");
            } else {
                hook.passwordSet(realm, user, password);
            }
        } catch (RuntimeException | LinkageError e) {
            // Never fail a password change over the verifier.  The class name only: a message can quote values.
            LOG.warnf("scramSha256: the jar that makes SCRAM verifiers failed (%s); this password gets none",
                    e.getClass().getName());
        }
        return null;
    }

    @Override
    public PolicyError validate(String user, String password) {
        return null;   // no user to make a verifier for
    }

    /** The policy's value is the iteration count: {@code scramSha256} alone is the default, {@code scramSha256(n)} is n. */
    @Override
    public Object parseConfig(String value) {
        int iterations;
        try {
            iterations = value == null || value.isBlank() ? DEFAULT_ITERATIONS : Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            throw new PasswordPolicyConfigException(ID + ": the value must be a number");
        }
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new PasswordPolicyConfigException(ID + ": the value must be " + MIN_ITERATIONS + " to " + MAX_ITERATIONS);
        }
        return iterations;
    }

    @Override
    public void close() {
    }
}
