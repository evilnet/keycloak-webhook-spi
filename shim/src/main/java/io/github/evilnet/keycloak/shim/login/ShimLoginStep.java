package io.github.evilnet.keycloak.shim.login;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * A login step of the IRC flows, as a realm's flows name it.
 *
 * <p>Keycloak fails every login through a flow that names a step it has not loaded.  So the names
 * live here, in the jar that changes least.  The step is the larger jar's when that is loaded
 * ({@link LoginStepHook}, registered under the step's id).  When it is not, or when it no longer
 * links against this Keycloak, the step succeeds and the login goes on as it would without the
 * step.  An exception the larger jar's step throws on its own is not caught.</p>
 */
public class ShimLoginStep implements Authenticator {

    private static final Logger LOG = Logger.getLogger(ShimLoginStep.class);
    /** Steps whose absence was already logged at WARN; a busy realm would otherwise log each login. */
    private static final Set<String> WARNED = ConcurrentHashMap.newKeySet();

    private final String id;

    public ShimLoginStep(String id) {
        this.id = id;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        LoginStepHook hook;
        try {
            hook = context.getSession().getProvider(LoginStepHook.class, id);
        } catch (RuntimeException | LinkageError e) {
            skipped("could not be looked up (" + e.getClass().getName() + ")");
            context.success();
            return;
        }
        if (hook == null) {
            skipped("is not loaded");
            context.success();
            return;
        }
        try {
            hook.authenticate(context);
        } catch (LinkageError e) {
            skipped("no longer links against this Keycloak (" + e.getClass().getName() + ")");
            context.success();
        }
    }

    private void skipped(String why) {
        if (WARNED.add(id + ": " + why)) {
            LOG.warnf("%s: the jar that implements this login step %s; logins go on without the step "
                    + "(logged once)", id, why);
        } else {
            LOG.debugf("%s: the jar that implements this login step %s", id, why);
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        context.success();   // the IRC steps never challenge with a form, so are never called back
    }

    @Override
    public boolean requiresUser() {
        return true;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;   // nothing for the user to set up
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
    }

    @Override
    public void close() {
    }
}
