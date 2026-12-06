package io.github.evilnet.keycloak.webhook;

import io.github.evilnet.keycloak.irc.AfterCommitJob;
import io.github.evilnet.keycloak.irc.scram.IrcScramCredentialProvider;
import io.github.evilnet.keycloak.irc.scram.LegacyScramAttributes;
import io.github.evilnet.keycloak.irc.scram.ScramVerifier;
import io.github.evilnet.keycloak.shim.policy.ScramPolicyHook;
import io.github.evilnet.keycloak.shim.policy.ShimPasswordPolicyProvider;
import org.jboss.logging.Logger;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;

/**
 * Password policy {@code scramSha256}: when a password is set through Keycloak, stores a
 * SCRAM-SHA-256 verifier of it as the user's {@code irc-scram-sha256} credential.  It never
 * rejects a password.
 *
 * <p>The policy runs before Keycloak saves the new password, so the verifier cannot be bound
 * to that password yet.  It is derived here and stored in the transaction's prepare phase,
 * after the new password is saved and before the commit, so the stored verifier is bound to
 * the new password.  The store happens only if the password was saved: for a user with a
 * local password, when the stored password credentials changed since validation; for a user
 * with none (an LDAP-linked user, whose password lives in the directory), when the new
 * password now validates for the user (for LDAP, a bind).  If the change was refused or
 * failed, nothing is stored; if the transaction rolls back, the prepare phase does not run.
 * After the store, every legacy attribute verifier of the user is removed
 * ({@link LegacyScramAttributes}): it is for the old password.  The removal runs after the
 * commit in a transaction of its own ({@link AfterCommitJob}), so its failure can neither
 * undo nor prevent the password change or the stored verifier.</p>
 *
 * <p>Pre-hashed passwords loaded through the admin API never reach a policy; those users get
 * a verifier at their first password login ({@code irc-credential-sync}).</p>
 */
public class ScramPasswordPolicyProvider implements ScramPolicyHook {

    private static final Logger LOG = Logger.getLogger(ScramPasswordPolicyProvider.class);

    private final KeycloakSession session;

    public ScramPasswordPolicyProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public void passwordSet(RealmModel realm, UserModel user, String password) {
        if (user == null || password == null || password.isEmpty()) {
            return;
        }
        try {
            StoreWhenPasswordSaved store = new StoreWhenPasswordSaved(
                    realm, user.getId(), IrcScramCredentialProvider.passwordFingerprint(user),
                    password, ScramVerifier.deriveRandom(password, iterations(realm)));
            session.getTransactionManager().enlistPrepare(store);
            // The removal runs in its own transaction after the commit, so a failed removal cannot undo the
            // password change or the store.  It is enlisted here and not from the prepare phase: Keycloak
            // 26.7 and later refuse an enlist once the commit has begun.  It removes only if the store happened.
            String realmId = realm.getId();
            String userId = user.getId();
            AfterCommitJob.enlist(session, "Legacy SCRAM attribute removal", userId, s -> {
                if (store.stored) {
                    LegacyScramAttributes.removeAll(s, realmId, userId);
                }
            });
        } catch (RuntimeException e) {
            // Never fail the password change over the verifier; log the class name only.
            LOG.warnf("SCRAM verifier not derived for user %s: %s", user.getId(), e.getClass().getName());
        }
    }

    /** The iteration count the realm's password policy asks for; {@value ScramVerifier#ITERATIONS} when the policy is absent. */
    public static int iterations(RealmModel realm) {
        Integer configured = realm.getPasswordPolicy() == null ? null
                : realm.getPasswordPolicy().getPolicyConfig(ShimPasswordPolicyProvider.ID);
        return configured == null ? ScramVerifier.ITERATIONS : configured;
    }

    @Override
    public void close() {
    }

    /** The deferred store: runs in the prepare phase, stores only if the new password was saved. */
    private final class StoreWhenPasswordSaved extends AbstractKeycloakTransaction {

        private final RealmModel realm;
        private final String userId;
        private final String fingerprintBefore;
        private final String password;
        private final ScramVerifier verifier;
        /** Set once the verifier is stored; read by the removal job, which runs later in the same request. */
        private boolean stored;

        StoreWhenPasswordSaved(RealmModel realm, String userId, String fingerprintBefore, String password,
                               ScramVerifier verifier) {
            this.realm = realm;
            this.userId = userId;
            this.fingerprintBefore = fingerprintBefore;
            this.password = password;
            this.verifier = verifier;
        }

        @Override
        protected void commitImpl() {
            try {
                UserModel user = session.users().getUserById(realm, userId);
                if (user == null || !passwordSaved(user)) {
                    return;
                }
                new IrcScramCredentialProvider(session).store(realm, user, verifier);
                stored = true;
            } catch (RuntimeException e) {
                // A throw here would fail the commit, and with it the password change.
                LOG.warnf("SCRAM verifier not stored for user %s: %s", userId, e.getClass().getName());
            }
        }

        /** A local password: its credentials changed.  None before or after (LDAP-linked): the new password validates. */
        private boolean passwordSaved(UserModel user) {
            String after = IrcScramCredentialProvider.passwordFingerprint(user);
            if (fingerprintBefore.isEmpty() && after.isEmpty()) {
                return user.credentialManager().isValid(UserCredentialModel.password(password));
            }
            return !after.equals(fingerprintBefore);
        }

        @Override
        protected void rollbackImpl() {
        }
    }
}
