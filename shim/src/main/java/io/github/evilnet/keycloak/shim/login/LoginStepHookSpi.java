package io.github.evilnet.keycloak.shim.login;

import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.provider.Spi;

/** Declares {@link LoginStepHook} to Keycloak, so the larger jar can register its steps. */
public class LoginStepHookSpi implements Spi {

    public static final String NAME = "irc-login-step-hook";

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
        return LoginStepHook.class;
    }

    @Override
    @SuppressWarnings("rawtypes")
    public Class<? extends ProviderFactory> getProviderFactoryClass() {
        return LoginStepHookFactory.class;
    }
}
