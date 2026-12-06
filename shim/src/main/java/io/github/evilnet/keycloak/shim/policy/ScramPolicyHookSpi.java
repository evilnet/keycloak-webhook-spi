package io.github.evilnet.keycloak.shim.policy;

import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.provider.Spi;

/** Declares {@link ScramPolicyHook} to Keycloak, so the larger jar can register its implementation. */
public class ScramPolicyHookSpi implements Spi {

    public static final String NAME = "irc-scram-policy-hook";

    @Override
    public boolean isInternal() {
        return true;
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public Class<? extends Provider> getProviderClass() {
        return ScramPolicyHook.class;
    }

    @Override
    @SuppressWarnings("rawtypes")
    public Class<? extends ProviderFactory> getProviderFactoryClass() {
        return ScramPolicyHookFactory.class;
    }
}
