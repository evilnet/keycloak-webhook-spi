package io.github.evilnet.keycloak.shim.policy;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.policy.PasswordPolicyProvider;
import org.keycloak.policy.PasswordPolicyProviderFactory;

/**
 * Registers {@link ShimPasswordPolicyProvider} under the id a realm's password policy names.
 *
 * <p>To enable it, add "scramSha256" to the realm's password policy (Authentication, Policies,
 * Password policy; or {@code "passwordPolicy": "scramSha256 and length(8) and ..."} through the
 * admin API).</p>
 */
public class ShimPasswordPolicyProviderFactory implements PasswordPolicyProviderFactory {

    @Override
    public PasswordPolicyProvider create(KeycloakSession session) {
        return new ShimPasswordPolicyProvider(session);
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return ShimPasswordPolicyProvider.ID;
    }

    @Override
    public String getDisplayName() {
        return "SCRAM-SHA-256";
    }

    @Override
    public String getConfigType() {
        return PasswordPolicyProvider.INT_CONFIG_TYPE;   // the iteration count of the verifiers
    }

    @Override
    public String getDefaultConfigValue() {
        return String.valueOf(ShimPasswordPolicyProvider.DEFAULT_ITERATIONS);
    }

    @Override
    public boolean isMultiplSupported() {
        return false;
    }
}
