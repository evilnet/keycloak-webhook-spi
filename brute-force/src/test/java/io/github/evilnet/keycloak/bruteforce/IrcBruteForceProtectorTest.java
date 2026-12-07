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
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserLoginFailureProvider;
import org.keycloak.models.UserModel;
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

        Fixture() {
            KeycloakContext ctx = fake(KeycloakContext.class, context);
            HostnameProvider hostnames = fake(HostnameProvider.class, Map.of());
            UserLoginFailureProvider failures = fake(UserLoginFailureProvider.class, Map.of());
            SingleUseObjectProvider objects = fake(SingleUseObjectProvider.class, Map.of());
            Map<String, Function<Object[], Object>> s = new HashMap<>();
            s.put("getContext", a -> ctx);
            s.put("getProvider", a -> a[0] == HostnameProvider.class ? hostnames : null);
            s.put("loginFailures", a -> failures);
            s.put("singleUseObjects", a -> objects);
            session = fake(KeycloakSession.class, s);
            context.put("getClient", a -> client);
        }

        Fixture client(ClientModel c) {
            client = c;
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
            return new IrcBruteForceProtector(session, new IrcBruteForceProtector.Node(Settings.from(k -> null),
                    new SlotLocks(), 50, new KeyLocks(4), new KeyLocks(4), ConcurrentHashMap.newKeySet(),
                    new LogOnce(debugRoom), new LogOnce(10)));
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
