package io.github.evilnet.keycloak.shim.login;

import java.util.Set;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderFactory;

/** The login step {@code irc-credential-sync}; see {@link ShimLoginStep}. */
public class CredentialSyncStepFactory extends ShimLoginStepFactory {

    public static final String PROVIDER_ID = "irc-credential-sync";
    /** The credential type of the SCRAM verifier this step keeps; the account page lists it for a flow with this step. */
    public static final String SCRAM_CREDENTIAL_TYPE = "irc-scram-sha256";

    public CredentialSyncStepFactory() {
        super(PROVIDER_ID);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "IRC credential sync";
    }

    @Override
    public String getHelpText() {
        return "Place after the password step: last in a direct-grant flow, directly after the password form "
                + "in a browser flow. Keeps the user's SCRAM-SHA-256 verifier for IRC logins "
                + "in step with the password just proven. Never fails a login.";
    }

    @Override
    public String getReferenceCategory() {
        return SCRAM_CREDENTIAL_TYPE;
    }

    /** The larger jar's further credential types, so the account page lists them; none while it is out. */
    @Override
    public Set<String> getOptionalReferenceCategories(KeycloakSession session) {
        try {
            return optionalCategories(session.getKeycloakSessionFactory().getProviderFactory(LoginStepHook.class, PROVIDER_ID));
        } catch (RuntimeException | LinkageError e) {
            return Set.of();
        }
    }

    static Set<String> optionalCategories(ProviderFactory<LoginStepHook> module) {
        return module instanceof LoginStepHookFactory ? ((LoginStepHookFactory) module).optionalReferenceCategories() : Set.of();
    }
}
