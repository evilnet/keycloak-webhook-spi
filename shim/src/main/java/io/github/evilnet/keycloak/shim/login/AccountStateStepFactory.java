package io.github.evilnet.keycloak.shim.login;

/** The login step {@code irc-account-state}; see {@link ShimLoginStep}. */
public class AccountStateStepFactory extends ShimLoginStepFactory {

    public static final String PROVIDER_ID = "irc-account-state";

    public AccountStateStepFactory() {
        super(PROVIDER_ID);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "IRC account state";
    }

    @Override
    public String getHelpText() {
        return "Direct grant only; place last, after the password step and every other factor. Refuses an account that is not fully "
                + "set up as Keycloak would, adding irc_state and irc_reasons to the error response.";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }
}
