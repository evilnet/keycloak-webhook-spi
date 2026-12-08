package io.github.evilnet.keycloak.irc.login;

import io.github.evilnet.keycloak.shim.login.CredentialSyncStepFactory;
import io.github.evilnet.keycloak.shim.login.LoginStepHook;
import io.github.evilnet.keycloak.shim.login.LoginStepHookFactory;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Registers {@link IrcCredentialSyncAuthenticator} as what the shim jar's login step
 * {@code irc-credential-sync} does.  The step itself is the shim jar's; its reference category is
 * the SCRAM credential type.
 */
public class IrcCredentialSyncAuthenticatorFactory implements LoginStepHookFactory {

    public static final String PROVIDER_ID = CredentialSyncStepFactory.PROVIDER_ID;

    private static final IrcCredentialSyncAuthenticator SINGLETON = new IrcCredentialSyncAuthenticator();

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
