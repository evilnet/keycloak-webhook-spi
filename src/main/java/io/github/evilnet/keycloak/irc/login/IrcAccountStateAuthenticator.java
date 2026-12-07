package io.github.evilnet.keycloak.irc.login;

import io.github.evilnet.keycloak.shim.login.LoginStepHook;
import io.github.evilnet.keycloak.irc.state.AccountState;
import io.github.evilnet.keycloak.irc.state.SecondFactors;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.keycloak.OAuthErrorException;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AuthenticationManager;

/**
 * Runs at the end of a direct-grant flow, after the password step and every other factor the flow
 * demands (so a password alone never earns a reason when a second factor is due).  It refuses an
 * account that is enabled but not fully set up the way Keycloak's password grant would a moment
 * later, with the same {@code error} and {@code error_description}, plus {@code irc_state} and
 * {@code irc_reasons} ({@link AccountState}) so the IRC server can tell the user why.
 *
 * <p>Before applying the rule it evaluates the realm's required-action triggers for the user, as
 * the password grant does after the flow, so an action Keycloak adds at login (for example
 * VERIFY_PROFILE for a profile the realm's user profile finds incomplete) is named too.</p>
 *
 * <p>The refusal is a forced challenge, not a failure: a failure would count against the user in
 * brute-force detection, and neither Keycloak's own refusal of such an account nor its refusal of
 * a disabled one does.  It records the event error Keycloak records ({@code resolve_required_actions}).
 * An {@code ok} account passes.  A disabled one is Keycloak's to refuse: its username step does,
 * before the password is checked, so it never reaches this step, which would let it pass.</p>
 */
public class IrcAccountStateAuthenticator implements LoginStepHook {

    /** Keycloak's own {@code error_description} for an account with pending required actions. */
    static final String NOT_FULLY_SET_UP = "Account is not fully set up";
    static final String SECOND_FACTOR_REQUIRED = "Second factor required";
    static final String SECOND_FACTOR = "second_factor";

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        RealmModel realm = context.getRealm();
        AuthenticationManager.evaluateRequiredActionTriggers(context.getSession(), context.getAuthenticationSession(),
                context.getHttpRequest(), context.getEvent(), realm, user);
        AccountState state = AccountState.forUser(realm, user, context.getAuthenticationSession().getRequiredActions());
        if (!"incomplete".equals(state.state())) {
            // The account is in order.  A password login still must not pass a second factor by.
            List<String> due = SecondFactors.due(context, user);
            if (due.isEmpty()) {
                context.success();
                return;
            }
            context.getEvent().user(user).detail(Details.REASON, SECOND_FACTOR_REQUIRED).error(Errors.NOT_ALLOWED);
            context.forceChallenge(Response.status(Response.Status.BAD_REQUEST)
                    .entity(secondFactorBody(due)).type(MediaType.APPLICATION_JSON_TYPE).build());
            return;
        }
        context.getEvent().user(user).detail(Details.REASON, NOT_FULLY_SET_UP).error(Errors.RESOLVE_REQUIRED_ACTIONS);
        context.forceChallenge(Response.status(Response.Status.BAD_REQUEST)
                .entity(body(state)).type(MediaType.APPLICATION_JSON_TYPE).build());
    }

    /** The refusal's JSON body: Keycloak's two fields first, then the IRC state and reasons. */
    /** The refusal of a password login that left a second factor unchecked; `due` names the factors. */
    static Map<String, Object> secondFactorBody(List<String> due) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", OAuthErrorException.INVALID_GRANT);
        body.put("error_description", SECOND_FACTOR_REQUIRED);
        body.put("irc_state", SECOND_FACTOR);
        body.put("irc_reasons", List.of(SECOND_FACTOR));
        body.put("irc_second_factors", due);
        return body;
    }

    static Map<String, Object> body(AccountState state) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", OAuthErrorException.INVALID_GRANT);
        body.put("error_description", NOT_FULLY_SET_UP);
        body.put("irc_state", state.state());
        body.put("irc_reasons", state.reasons());
        return body;
    }

    @Override
    public void close() {
    }
}
