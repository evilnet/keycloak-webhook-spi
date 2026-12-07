package io.github.evilnet.keycloak.bruteforce;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.services.managers.BruteForceProtectorFactory;

/**
 * Installs {@link IrcBruteForceProtector}. Its order is above the default's (0), so with the jar
 * installed Keycloak picks it for {@code bruteForceProtector} without further configuration.
 */
public class IrcBruteForceProtectorFactory implements BruteForceProtectorFactory {
    public static final String ID = "irc-brute-force";

    private static final Logger log = Logger.getLogger(IrcBruteForceProtectorFactory.class);
    /** Keycloak's own bound for its map of logins in progress. */
    private static final int MAX_IN_FLIGHT = 1000;

    /** How many clients' ignored address headers are remembered (client ids come from the realms). */
    private static final int MAX_LOGGED_CLIENTS = 1000;

    /** Stripes per lock family: enough that unrelated users and sources rarely share one. */
    private static final int LOCK_STRIPES = 256;

    private final InFlight inFlight = new InFlight(MAX_IN_FLIGHT);
    private final KeyLocks userLocks = new KeyLocks(LOCK_STRIPES);
    private final KeyLocks sourceLocks = new KeyLocks(LOCK_STRIPES);
    private final Set<String> warnedRealms = ConcurrentHashMap.newKeySet();
    /** Clients whose ignored address header has been logged at debug level; bounded, then it stops adding. */
    private final LogOnce ignoredHeaders = new LogOnce(MAX_LOGGED_CLIENTS);
    /** Clients warned about as unmarked relays; a set of its own, bounded the same way. */
    private final LogOnce unmarkedRelays = new LogOnce(MAX_LOGGED_CLIENTS);
    private IrcBruteForceProtector.Node node;

    @Override
    public BruteForceProtector create(KeycloakSession session) {
        return new IrcBruteForceProtector(session, node);
    }

    @Override
    public void init(Config.Scope config) {
        // A bad value throws here, which stops Keycloak's start with the setting named.
        Settings settings = Settings.from(config::get);
        node = new IrcBruteForceProtector.Node(settings, inFlight, userLocks, sourceLocks, warnedRealms,
                ignoredHeaders, unmarkedRelays);
        String shared = config.get("sharedAddresses");
        log.infof("irc-brute-force: settings shared-addresses=%s pool-factor=%d familiar-ttl=%d source-limit=%d "
                + "source-window=%d ipv6-prefix=%d",
                shared == null || shared.isBlank() ? "(none)" : shared.trim(), settings.poolFactor(),
                settings.familiarTtlSeconds(), settings.sourceLimit(), settings.sourceWindowSeconds(),
                settings.ipv6Prefix());
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public int order() {
        return 100;
    }
}
