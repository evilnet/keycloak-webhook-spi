package io.github.evilnet.keycloak.shim.login;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.provider.Provider;

/**
 * What a login step of the IRC flows does.  The shim owns the step's name (the provider id a
 * realm's flows carry); the larger jar implements this under the same id.
 */
public interface LoginStepHook extends Provider {

    /** The step: it must end in one of the context's outcomes, as an authenticator's does. */
    void authenticate(AuthenticationFlowContext context);
}
