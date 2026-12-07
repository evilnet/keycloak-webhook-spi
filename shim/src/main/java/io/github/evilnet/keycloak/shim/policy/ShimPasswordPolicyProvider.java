package io.github.evilnet.keycloak.shim.policy;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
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

    @Override
    public Object parseConfig(String value) {
        return null;   // the policy takes no configuration
    }

    @Override
    public void close() {
    }
}
