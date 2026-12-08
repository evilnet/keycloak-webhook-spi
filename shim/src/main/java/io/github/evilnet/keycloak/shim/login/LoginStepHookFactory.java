package io.github.evilnet.keycloak.shim.login;

import java.util.Set;
import org.keycloak.provider.ProviderFactory;

public interface LoginStepHookFactory extends ProviderFactory<LoginStepHook> {

    /** Further credential types the account page lists because a flow has this step; none by default. */
    default Set<String> optionalReferenceCategories() {
        return Set.of();
    }
}
