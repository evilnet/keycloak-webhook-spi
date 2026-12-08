package io.github.evilnet.keycloak.irc.state;

import org.keycloak.events.EventBuilder;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.RootAuthenticationSessionModel;

/**
 * The account state a login would find, for a caller that is not a login: the read endpoint, which
 * answers for SCRAM, ECDSA and certificate logins that never reach the password grant.
 *
 * <p>Keycloak decides some required actions only at login, by running each action's trigger on the
 * login's authentication session (VERIFY_EMAIL for an unverified email in a realm that verifies
 * emails, VERIFY_PROFILE for a profile the realm finds incomplete, ...).  Some triggers store the
 * action on the user, others leave it on the session only, and their conditions change between
 * Keycloak versions.  So instead of copying the conditions, this runs the triggers themselves, the
 * call the password grant and {@code irc-account-state} make, on an authentication session made for
 * the purpose and removed again.</p>
 *
 * <p>It runs in a transaction of its own that is always rolled back: a trigger may write to the user
 * (a login does store VERIFY_EMAIL), and a read must leave the user as it found them and must not
 * roll back whatever else the request does.  The session is created and removed inside that
 * transaction, so it never reaches the authentication-session cache.</p>
 *
 * <p>The session is not marked as having checked a password, because none was.  Keycloak applies
 * password expiry only to a session so marked, so expiry is not reported here until a password
 * login has stored UPDATE_PASSWORD on the user.</p>
 */
public final class LoginTriggers {

    private LoginTriggers() {
    }

    /**
     * The state of {@code user} with the realm's login triggers applied.  {@code client} is the client
     * the authentication session is made for (a session needs one; the caller's own serves).
     */
    public static AccountState evaluate(KeycloakSession session, RealmModel realm, UserModel user, ClientModel client) {
        if (!user.isEnabled()) {
            return AccountState.forUser(realm, user);   // disabled whatever is pending; a login never gets as far as the triggers
        }
        HttpRequest request = session.getContext().getHttpRequest();
        String realmId = realm.getId();
        String userId = user.getId();
        String clientId = client.getId();
        AccountState state = KeycloakModelUtils.runJobInTransactionWithResult(
                session.getKeycloakSessionFactory(), session.getContext(), inner -> {
                    try {
                        RealmModel innerRealm = inner.realms().getRealm(realmId);
                        UserModel innerUser = innerRealm == null ? null : inner.users().getUserById(innerRealm, userId);
                        ClientModel innerClient = innerRealm == null ? null : innerRealm.getClientById(clientId);
                        if (innerUser == null || innerClient == null) {
                            return null;   // removed while this request ran
                        }
                        return onThrowawaySession(inner, innerRealm, innerUser, innerClient, request);
                    } finally {
                        inner.getTransactionManager().setRollbackOnly();
                    }
                }, "irc-login-triggers");
        return state != null ? state : AccountState.forUser(realm, user);
    }

    private static AccountState onThrowawaySession(KeycloakSession session, RealmModel realm, UserModel user,
                                                   ClientModel client, HttpRequest request) {
        RootAuthenticationSessionModel root = session.authenticationSessions().createRootAuthenticationSession(realm);
        try {
            AuthenticationSessionModel auth = root.createAuthenticationSession(client);
            auth.setAuthenticatedUser(user);
            AuthenticationManager.evaluateRequiredActionTriggers(session, auth, request,
                    new EventBuilder(realm, session), realm, user);
            return AccountState.forUser(realm, user, auth.getRequiredActions());
        } finally {
            session.authenticationSessions().removeRootAuthenticationSession(realm, root);
        }
    }
}
