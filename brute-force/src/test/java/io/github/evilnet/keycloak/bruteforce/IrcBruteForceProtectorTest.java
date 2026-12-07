package io.github.evilnet.keycloak.bruteforce;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import jakarta.enterprise.context.ContextNotActiveException;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.UriInfo;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.jboss.logmanager.formatters.PatternFormatter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.common.ClientConnection;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransaction;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserLoginFailureModel;
import org.keycloak.models.UserLoginFailureProvider;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.urls.HostnameProvider;
import org.keycloak.urls.UrlType;

/**
 * The adapter's own request handling, on stand-ins for Keycloak's session and context (built
 * with {@link Proxy}; every method a test does not name answers null, false or 0).
 */
class IrcBruteForceProtectorTest {
    static final String TOKEN = "realms/r1/protocol/openid-connect/token";

    private final List<LogRecord> logged = new ArrayList<>();
    private final Handler capture = new Handler() {
        @Override
        public void publish(LogRecord r) {
            logged.add(r);
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }
    };
    private static final PatternFormatter MESSAGE = new PatternFormatter("%s");
    private Logger logger;
    private Level levelBefore;
    private boolean parentsBefore;

    @BeforeEach
    void captureLog() {
        logger = Logger.getLogger(IrcBruteForceProtector.class.getName());
        levelBefore = logger.getLevel();
        parentsBefore = logger.getUseParentHandlers();
        logger.setLevel(Level.ALL); // debug on, as with --log-level=...bruteforce:debug
        logger.setUseParentHandlers(false); // captured, not printed
        logger.addHandler(capture);
    }

    @AfterEach
    void releaseLog() {
        logger.removeHandler(capture);
        logger.setUseParentHandlers(parentsBefore);
        logger.setLevel(levelBefore);
    }

    // ------------------------------------------------------------------ no request

    @Test
    void noRequestIsAnUnknownSource() {
        Fixture f = new Fixture().noRequest().client(client("relay", false, "true"));
        assertEquals(Source.UNKNOWN, f.protector().source(f.session, f.realm, null));
        assertTrue(warnings().isEmpty(), () -> "unexpected warnings: " + texts(warnings()));
    }

    @Test
    void successfulLoginWithNoRequestDoesNothing() {
        Fixture f = new Fixture().noRequest().client(client("relay", false, "true"));
        assertDoesNotThrow(() -> f.protector().successfulLogin(f.realm, f.user, null, null, Set.of("password")));
    }

    @Test
    void lockCheckWithNoRequestReadsTheRecordsWithoutAWarning() {
        Fixture f = new Fixture().noRequest();
        assertFalse(f.protector().isTemporarilyDisabled(f.session, f.realm, f.user));
        assertTrue(warnings().isEmpty(), () -> "unexpected warnings: " + texts(warnings()));
    }

    // ------------------------------------------------------------------ the address header outside a relay

    @Test
    void unmarkedConfidentialClientWarnsOncePerClient() {
        Fixture f = new Fixture().request(TOKEN, "password", "203.0.113.9", "198.51.100.4")
                .client(client("plain", false, null));
        IrcBruteForceProtector p = f.protector();
        assertEquals(new Source(true, "198.51.100.4"), p.source(f.session, f.realm, null));
        assertEquals(new Source(true, "198.51.100.4"), p.source(f.session, f.realm, null));
        List<LogRecord> w = warnings();
        assertEquals(1, w.size(), () -> "expected one warning, got " + texts(logged));
        String text = text(w.get(0));
        assertTrue(text.contains("client plain"), text);
        assertTrue(text.contains("irc.relay"), text);
        assertTrue(text.contains("X-IRC-Client-Address"), text);
        assertFalse(text.contains("203.0.113.9"), "the header's value must not be logged: " + text);
        // ... and the same client's debug line is not used for it
        assertTrue(debugs().isEmpty(), () -> "unexpected debug lines: " + texts(debugs()));
    }

    @Test
    void unmarkedClientsAreWarnedEachOnce() {
        Fixture f = new Fixture().request(TOKEN, "password", "203.0.113.9", "198.51.100.4");
        IrcBruteForceProtector p = f.protector();
        f.client(client("plain", false, null));
        p.source(f.session, f.realm, null);
        f.client(client("plain2", false, "false"));
        p.source(f.session, f.realm, null);
        assertEquals(2, warnings().size(), () -> texts(logged).toString());
    }

    @Test
    void debugLinesDoNotUseUpTheWarningsRoom() {
        Fixture f = new Fixture().request(TOKEN, "password", "203.0.113.9", "198.51.100.4");
        IrcBruteForceProtector p = f.protector(1);
        f.client(client("web", true, "true"));
        p.source(f.session, f.realm, null); // the one debug line there is room for
        f.client(client("web2", true, "true"));
        p.source(f.session, f.realm, null); // no room: not logged
        assertEquals(1, debugs().size(), () -> texts(logged).toString());
        f.client(client("plain", false, null));
        p.source(f.session, f.realm, null);
        assertEquals(1, warnings().size(), () -> "expected the warning although the debug set is full: " + texts(logged));
    }

    @Test
    void publicClientWithTheHeaderIsDebugOnly() {
        Fixture f = new Fixture().request(TOKEN, "password", "203.0.113.9", "198.51.100.4")
                .client(client("web", true, "true"));
        assertEquals(new Source(true, "198.51.100.4"), f.protector().source(f.session, f.realm, null));
        assertTrue(warnings().isEmpty(), () -> "unexpected warnings: " + texts(warnings()));
        assertEquals(1, debugs().size(), () -> texts(logged).toString());
    }

    @Test
    void browserFlowWithTheHeaderIsDebugOnly() {
        Fixture f = new Fixture().request("realms/r1/login-actions/authenticate", null, "203.0.113.9", "198.51.100.4")
                .client(client("plain", false, null));
        assertEquals(new Source(true, "198.51.100.4"), f.protector().source(f.session, f.realm, null));
        assertTrue(warnings().isEmpty(), () -> "unexpected warnings: " + texts(warnings()));
        assertEquals(1, debugs().size(), () -> texts(logged).toString());
    }

    @Test
    void unmarkedClientWithoutTheHeaderIsSilent() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4")
                .client(client("plain", false, null));
        assertEquals(new Source(true, "198.51.100.4"), f.protector().source(f.session, f.realm, null));
        assertTrue(logged.isEmpty(), () -> texts(logged).toString());
    }

    @Test
    void markedRelayUsesTheHeader() {
        Fixture f = new Fixture().request(TOKEN, "password", "203.0.113.9", "198.51.100.4")
                .client(client("relay", false, "true"));
        assertEquals(new Source(true, "203.0.113.9"), f.protector().source(f.session, f.realm, null));
        assertTrue(logged.isEmpty(), () -> texts(logged).toString());
    }

    /** Keycloak strips control characters from form values before it picks the grant; so must the relay test. */
    @Test
    void markedRelaysGrantTypeIsReadAsKeycloakReadsIt() {
        Fixture f = new Fixture().request(TOKEN, "pass\u0000word\n", "203.0.113.9", "198.51.100.4")
                .client(client("relay", false, "true"));
        assertEquals(new Source(true, "203.0.113.9"), f.protector().source(f.session, f.realm, null));
        assertTrue(logged.isEmpty(), () -> texts(logged).toString());
    }

    // ------------------------------------------------------------------ when an outcome is written

    @Test
    void failureIsWrittenInTheRequestsOwnSession() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.protector().failedLogin(f.realm, f.user, null, null, null);
        assertEquals(1, f.failureRecordsAdded, "the per-account record is written through the request's session");
        assertEquals(0, f.sessionsOpened, "no second session, so no second database connection");
        assertTrue(logged.isEmpty(), () -> texts(logged).toString());
    }

    @Test
    void failuresWriteLocksAreKeptUntilTheRequestEnds() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.protector().failedLogin(f.realm, f.user, null, null, null);
        assertEquals(2, f.slots.size(), "the account's and the address's write locks");
        f.end(true);
        assertEquals(0, f.slots.size());
    }

    @Test
    void failuresWriteLocksAreGivenBackWhenTheRequestRollsBack() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.protector().failedLogin(f.realm, f.user, null, null, null);
        f.end(false);
        assertEquals(0, f.slots.size());
    }

    /** The count must not go with the request: it is written again, apart, once the rollback is done. */
    @Test
    void rolledBackRequestStillCountsItsFailure() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.protector().failedLogin(f.realm, f.user, null, null, null);
        assertEquals(0, f.sessionsOpened);
        f.end(false);
        assertEquals(1, f.sessionsOpened, "a session of its own, after the rollback");
        assertEquals(2, f.slotsHeldWhenASessionOpened, "written before the request's locks are let go");
        assertEquals(0, f.slots.size());
    }

    /** A login waiting for this one's slot must find the count: the slot is let go only after the write. */
    @Test
    void rolledBackFailureIsWrittenBeforeTheCheckSlotsAreReleased() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.authenticating();
        IrcBruteForceProtector p = f.protector();
        assertFalse(p.isTemporarilyDisabled(f.session, f.realm, f.user));
        int checkSlots = f.slots.size();
        assertTrue(checkSlots > 0, "the check takes slots");
        p.failedLogin(f.realm, f.user, null, null, null);
        f.end(false);
        assertEquals(checkSlots + 2, f.slotsHeldWhenASessionOpened);
        assertEquals(0, f.slots.size());
    }

    @Test
    void committedRequestCountsItsFailureOnce() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.protector().failedLogin(f.realm, f.user, null, null, null);
        f.end(true);
        assertEquals(1, f.failureRecordsAdded);
        assertEquals(0, f.sessionsOpened);
    }

    /** Nothing written in a request whose commit has begun would be kept: such a failure is written apart at once. */
    @Test
    void failureAfterTheCommitHasBegunIsWrittenApart() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.commitHasBegun = true;
        f.protector().failedLogin(f.realm, f.user, null, null, null);
        assertEquals(1, f.sessionsOpened);
        assertEquals(0, f.failureRecordsAdded);
        assertEquals(0, f.slots.size());
    }

    @Test
    void failureIsRecordedEvenWhenTheWriteLockIsBusy() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        Fixture other = new Fixture().request(TOKEN, "password", null, "203.0.113.77").client(client("plain", false, null));
        other.slots = f.slots;
        other.protector().failedLogin(other.realm, other.user, null, null, null);   // holds the account's write lock
        f.protector().failedLogin(f.realm, f.user, null, null, null);
        assertEquals(1, f.failureRecordsAdded);
        assertEquals(1, warnings().size(), () -> texts(logged).toString());
        assertTrue(text(warnings().get(0)).contains("without the write lock"), text(warnings().get(0)));
        f.end(true);
        other.end(true);
        assertEquals(0, f.slots.size());
    }

    @Test
    void successIsRecordedOnlyOnceTheRequestHasCommitted() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.protector().successfulLogin(f.realm, f.user, null, null, Set.of("password"));
        assertEquals(0, f.sessionsOpened, "nothing is written while the request can still fail");
        f.end(true);
        assertEquals(1, f.sessionsOpened);
        assertEquals(0, f.slots.size());
    }

    @Test
    void rolledBackRequestRecordsNoSuccess() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.protector().successfulLogin(f.realm, f.user, null, null, Set.of("password"));
        f.end(false);
        assertEquals(0, f.sessionsOpened);
    }

    @Test
    void successAfterTheCommitHasBegunIsRecordedAtOnce() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        f.commitHasBegun = true;
        f.protector().successfulLogin(f.realm, f.user, null, null, Set.of("password"));
        assertEquals(1, f.sessionsOpened);
    }

    @Test
    void successDoesNotWaitForAWriteLockItsOwnRequestHolds() {
        Fixture f = new Fixture().request(TOKEN, "password", null, "198.51.100.4").client(client("plain", false, null));
        IrcBruteForceProtector p = f.protector(10, 60_000);
        f.commitHasBegun = false;
        p.failedLogin(f.realm, f.user, null, null, null);
        f.commitHasBegun = true;   // the success is then recorded at once, with the failure's locks still held
        long before = System.nanoTime();
        p.successfulLogin(f.realm, f.user, null, null, Set.of("password"));
        assertTrue(System.nanoTime() - before < 10_000_000_000L, "waited for its own request's lock");
        assertEquals(1, f.sessionsOpened);
    }

    // ------------------------------------------------------------------ helpers

    private List<LogRecord> warnings() {
        return logged.stream().filter(r -> r.getLevel().intValue() == Level.WARNING.intValue()).toList();
    }

    private List<LogRecord> debugs() {
        return logged.stream().filter(r -> r.getLevel().intValue() == Level.FINE.intValue()).toList();
    }

    private static String text(LogRecord r) {
        return MESSAGE.format(r);
    }

    private static List<String> texts(List<LogRecord> rs) {
        return rs.stream().map(IrcBruteForceProtectorTest::text).toList();
    }

    static ClientModel client(String clientId, boolean publicClient, String relayAttribute) {
        return fake(ClientModel.class, Map.of(
                "getClientId", a -> clientId,
                "isPublicClient", a -> publicClient,
                "isBearerOnly", a -> false,
                "getAttribute", a -> IrcBruteForceProtector.RELAY_ATTRIBUTE.equals(a[0]) ? relayAttribute : null));
    }

    /** A session, its context and a realm with detection on and Keycloak's other defaults off. */
    static final class Fixture {
        final Map<String, Function<Object[], Object>> context = new HashMap<>();
        final KeycloakSession session;
        final RealmModel realm = fake(RealmModel.class, Map.of(
                "getId", a -> "r1-id",
                "getName", a -> "r1",
                "isBruteForceProtected", a -> true));
        final UserModel user = fake(UserModel.class, Map.of("getId", a -> "u1"));
        ClientModel client;
        SlotLocks slots = new SlotLocks();
        /** What the request has enlisted to run after its transaction; {@link #end} runs it. */
        final List<KeycloakTransaction> afterCompletion = new ArrayList<>();
        final Map<String, Object> attributes = new HashMap<>();
        /** Keycloak 26.7 and later refuse to enlist once a commit has begun. */
        boolean commitHasBegun;
        /** Per-account records added through this session. */
        int failureRecordsAdded;
        /** Times the session factory was asked for, which is how a second session starts. */
        int sessionsOpened;
        /** How many slots and write locks were held when it was last asked for. */
        int slotsHeldWhenASessionOpened = -1;

        Fixture() {
            KeycloakContext ctx = fake(KeycloakContext.class, context);
            HostnameProvider hostnames = fake(HostnameProvider.class, Map.of());
            UserLoginFailureModel record = fake(UserLoginFailureModel.class, Map.of());
            UserLoginFailureProvider failures = fake(UserLoginFailureProvider.class, Map.of(
                    "addUserLoginFailure", a -> {
                        failureRecordsAdded++;
                        return record;
                    }));
            KeycloakTransactionManager transactions = fake(KeycloakTransactionManager.class, Map.of(
                    "enlistAfterCompletion", a -> {
                        if (commitHasBegun) {
                            throw new IllegalStateException("Transaction already completed");
                        }
                        KeycloakTransaction tx = (KeycloakTransaction) a[0];
                        tx.begin();   // as Keycloak's manager does for a transaction enlisted while it is active
                        afterCompletion.add(tx);
                        return null;
                    }));
            SingleUseObjectProvider objects = fake(SingleUseObjectProvider.class, Map.of());
            Map<String, Function<Object[], Object>> s = new HashMap<>();
            s.put("getContext", a -> ctx);
            s.put("getProvider", a -> a[0] == HostnameProvider.class ? hostnames : null);
            s.put("loginFailures", a -> failures);
            s.put("singleUseObjects", a -> objects);
            s.put("getTransactionManager", a -> transactions);
            s.put("getAttribute", a -> attributes.get((String) a[0]));
            s.put("setAttribute", a -> attributes.put((String) a[0], a[1]));
            s.put("getKeycloakSessionFactory", a -> {
                sessionsOpened++;
                slotsHeldWhenASessionOpened = slots.size();
                throw new IllegalStateException("no second session in this test");
            });
            session = fake(KeycloakSession.class, s);
            context.put("getClient", a -> client);
        }

        Fixture client(ClientModel c) {
            client = c;
            return this;
        }

        /** A login is under way: the context has an authentication session. */
        Fixture authenticating() {
            AuthenticationSessionModel auth = fake(AuthenticationSessionModel.class, Map.of());
            context.put("getAuthenticationSession", a -> auth);
            return this;
        }

        /** No HTTP request: Keycloak's context throws, as DefaultKeycloakContext does. */
        Fixture noRequest() {
            UriInfo uri = fake(UriInfo.class, Map.of(), true);
            context.put("getHttpRequest", a -> {
                throw new ContextNotActiveException();
            });
            context.put("getRequestHeaders", a -> {
                throw new ContextNotActiveException();
            });
            context.put("getUri", a -> new KeycloakUriInfo(session, UrlType.FRONTEND, uri));
            context.put("getConnection", a -> new ClientConnection() {
            });
            return this;
        }

        Fixture request(String path, String grantType, String header, String remoteAddr) {
            UriInfo uri = fake(UriInfo.class, Map.of("getPath", a -> path));
            HttpHeaders headers = fake(HttpHeaders.class, Map.of(
                    "getHeaderString", a -> IrcBruteForceProtector.ADDRESS_HEADER.equalsIgnoreCase((String) a[0]) ? header : null));
            MultivaluedHashMap<String, String> form = new MultivaluedHashMap<>();
            if (grantType != null) {
                form.putSingle("grant_type", grantType);
            }
            HttpRequest request = fake(HttpRequest.class, Map.of(
                    "getHttpHeaders", a -> headers,
                    "getDecodedFormParameters", a -> form));
            context.put("getHttpRequest", a -> request);
            context.put("getRequestHeaders", a -> headers);
            context.put("getUri", a -> new KeycloakUriInfo(session, UrlType.FRONTEND, uri));
            context.put("getConnection", a -> new ClientConnection() {
                @Override
                public String getRemoteAddr() {
                    return remoteAddr;
                }
            });
            return this;
        }

        IrcBruteForceProtector protector() {
            return protector(10);
        }

        /** {@code debugRoom}: how many clients' debug lines are remembered. */
        IrcBruteForceProtector protector(int debugRoom) {
            return protector(debugRoom, 50);
        }

        IrcBruteForceProtector protector(int debugRoom, long writeWaitMillis) {
            return new IrcBruteForceProtector(session, new IrcBruteForceProtector.Node(Settings.from(k -> null),
                    slots, 50, writeWaitMillis, ConcurrentHashMap.newKeySet(),
                    new LogOnce(debugRoom), new LogOnce(10)));
        }

        /** The request's transaction ends: what was enlisted to run after it runs, in order. */
        void end(boolean commit) {
            for (KeycloakTransaction tx : afterCompletion) {
                if (commit) {
                    tx.commit();
                } else {
                    tx.rollback();
                }
            }
            afterCompletion.clear();
        }
    }

    static <T> T fake(Class<T> type, Map<String, Function<Object[], Object>> answers) {
        return fake(type, answers, false);
    }

    /** {@code inactive}: every method not named throws ContextNotActiveException (a request-less UriInfo). */
    static <T> T fake(Class<T> type, Map<String, Function<Object[], Object>> answers, boolean inactive) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, (proxy, m, args) -> {
            Function<Object[], Object> answer = answers.get(m.getName());
            if (answer != null) {
                return answer.apply(args == null ? new Object[0] : args);
            }
            switch (m.getName()) {
                case "toString":
                    return type.getSimpleName() + " stand-in";
                case "hashCode":
                    return System.identityHashCode(proxy);
                case "equals":
                    return proxy == args[0];
                default:
                    break;
            }
            if (inactive) {
                throw new ContextNotActiveException();
            }
            Class<?> r = m.getReturnType();
            if (r == boolean.class) {
                return false;
            }
            if (r == int.class) {
                return 0;
            }
            if (r == long.class) {
                return 0L;
            }
            return null;
        }));
    }
}
