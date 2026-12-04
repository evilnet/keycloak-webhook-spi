package net.afternet.keycloak.bruteforce;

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

    private final InFlight inFlight = new InFlight(MAX_IN_FLIGHT);
    private final Set<String> warnedRealms = ConcurrentHashMap.newKeySet();
    private Settings settings;

    @Override
    public BruteForceProtector create(KeycloakSession session) {
        return new IrcBruteForceProtector(session, settings, inFlight, warnedRealms);
    }

    @Override
    public void init(Config.Scope config) {
        // A bad value throws here, which stops Keycloak's start with the setting named.
        settings = Settings.from(config::get);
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
