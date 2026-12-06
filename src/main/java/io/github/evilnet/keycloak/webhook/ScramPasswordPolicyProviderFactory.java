package io.github.evilnet.keycloak.webhook;

import io.github.evilnet.keycloak.shim.policy.ScramPolicyHook;
import io.github.evilnet.keycloak.shim.policy.ScramPolicyHookFactory;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Registers {@link ScramPasswordPolicyProvider} as the shim jar's {@link ScramPolicyHook}.
 *
 * <p>The {@code scramSha256} password policy is the shim jar's.  To enable it, add
 * "scramSha256" to the realm's password policy:</p>
 * <pre>
 *   Realm Settings -> Authentication -> Password Policy -> Add Policy -> scramSha256
 * </pre>
 *
 * <p>Or via Admin API:</p>
 * <pre>
 *   PUT /admin/realms/{realm}
 *   { "passwordPolicy": "scramSha256 and length(8) and ..." }
 * </pre>
 */
public class ScramPasswordPolicyProviderFactory implements ScramPolicyHookFactory {

    private static final Logger LOG = Logger.getLogger(ScramPasswordPolicyProviderFactory.class);


    @Override
    public ScramPolicyHook create(KeycloakSession session) {
        return new ScramPasswordPolicyProvider(session);
    }

    @Override
    public void init(Config.Scope config) {
        LOG.info("ScramPasswordPolicyProviderFactory initialized - SCRAM-SHA-256 credentials will be generated when this policy is enabled");
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // Nothing to do
    }

    @Override
    public void close() {
        // Nothing to close
    }

    @Override
    public String getId() {
        return ScramPolicyHook.MODULE;
    }
}
