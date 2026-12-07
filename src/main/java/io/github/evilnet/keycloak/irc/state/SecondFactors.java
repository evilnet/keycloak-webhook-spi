package io.github.evilnet.keycloak.irc.state;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.CommonClientSessionModel.ExecutionStatus;

/**
 * The second factors a user has in Keycloak, and which of them a password login has not checked.
 *
 * <p>A user who has a second factor must not be reachable by a password alone.  On IRC that rules
 * out SCRAM, which proves only the password, so the read endpoint serves no verifier for such a
 * user; and it rules out a password grant unless the flow itself checked the factor.  Keycloak's
 * own OTP step does that when the grant carries a code; nothing in a password grant can check a
 * security key.  Logins by ECDSA key or certificate, and the browser sign-in behind OAUTHBEARER,
 * are not affected.</p>
 *
 * <p>A passkey for passwordless login ({@code webauthn-passwordless}) is not counted: it stands in
 * for the password in the browser, it is not a factor due after one.</p>
 */
public final class SecondFactors {

    public static final String OTP = "otp";
    public static final String WEBAUTHN = "webauthn";
    /** The credential types that are second factors, by Keycloak's own type names. */
    private static final Set<String> TYPES = Set.of(OTP, WEBAUTHN);
    /** Keycloak's authenticators that check a one-time code, in a direct-grant and in a browser flow. */
    private static final Set<String> OTP_STEPS = Set.of("direct-grant-validate-otp", "auth-otp-form");

    private SecondFactors() {
    }

    /** The second factors among these credential types: each once, sorted. */
    public static List<String> among(Stream<String> credentialTypes) {
        return credentialTypes.filter(TYPES::contains).distinct().sorted().toList();
    }

    /** The second factors this user has stored in Keycloak. */
    public static List<String> of(UserModel user) {
        return among(user.credentialManager().getStoredCredentialsStream().map(CredentialModel::getType));
    }

    /** Of `factors`, those still due after a password login in whose flow an OTP step did or did not succeed. */
    public static List<String> due(List<String> factors, boolean otpChecked) {
        List<String> due = new ArrayList<>(factors);
        if (otpChecked) {
            due.remove(OTP);
        }
        return List.copyOf(due);
    }

    /** The user's second factors that the login flow now running has not checked. */
    public static List<String> due(AuthenticationFlowContext context, UserModel user) {
        List<String> factors = of(user);
        return factors.isEmpty() ? factors : due(factors, otpChecked(context));
    }

    private static boolean otpChecked(AuthenticationFlowContext context) {
        RealmModel realm = context.getRealm();
        Map<String, ExecutionStatus> statuses = context.getAuthenticationSession().getExecutionStatus();
        return statuses.entrySet().stream()
                .filter(e -> e.getValue() == ExecutionStatus.SUCCESS)
                .map(e -> realm.getAuthenticationExecutionById(e.getKey()))
                .anyMatch(SecondFactors::isOtpStep);
    }

    private static boolean isOtpStep(AuthenticationExecutionModel execution) {
        return execution != null && execution.getAuthenticator() != null && OTP_STEPS.contains(execution.getAuthenticator());
    }
}
