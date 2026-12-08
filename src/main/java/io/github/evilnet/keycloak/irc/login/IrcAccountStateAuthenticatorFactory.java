package io.github.evilnet.keycloak.irc.login;

import io.github.evilnet.keycloak.shim.login.AccountStateStepFactory;
import io.github.evilnet.keycloak.shim.login.LoginStepHook;
import io.github.evilnet.keycloak.shim.login.LoginStepHookFactory;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Registers {@link IrcAccountStateAuthenticator} as what the shim jar's login step
 * {@code irc-account-state} does (direct-grant flows).  The step itself, the name a flow carries
 * and what the admin console shows of it, is the shim jar's.
 */
public class IrcAccountStateAuthenticatorFactory implements LoginStepHookFactory {

    public static final String PROVIDER_ID = AccountStateStepFactory.PROVIDER_ID;

    private static final IrcAccountStateAuthenticator SINGLETON = new IrcAccountStateAuthenticator();

    @Override
    public LoginStepHook create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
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
}
