package io.github.evilnet.keycloak.shim.policy;

import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.Provider;

/**
 * What happens when a password is set under the {@code scramSha256} password policy.  The shim
 * owns the policy's name; the larger jar implements this under the provider id {@link #MODULE}.
 */
public interface ScramPolicyHook extends Provider {

    /** The provider id the shim's policy looks for. */
    String MODULE = "module";

    /** Called for each password Keycloak is about to set for a user.  It cannot refuse the password. */
    void passwordSet(RealmModel realm, UserModel user, String password);
}
