package io.github.evilnet.keycloak.webhook;

import io.github.evilnet.keycloak.shim.policy.ScramPolicyHook;
import io.github.evilnet.keycloak.shim.policy.ScramPolicyHookFactory;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Registers {@link ScramPasswordPolicyProvider} as the shim jar's {@link ScramPolicyHook}: what
 * happens when a password is set under the {@code scramSha256} password policy.  The policy
 * itself, the name a realm's password policy carries and its iteration count, is the shim jar's.
 */
public class ScramPasswordPolicyProviderFactory implements ScramPolicyHookFactory {

    @Override
    public ScramPolicyHook create(KeycloakSession session) {
        return new ScramPasswordPolicyProvider(session);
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
        return ScramPolicyHook.MODULE;
    }
}
