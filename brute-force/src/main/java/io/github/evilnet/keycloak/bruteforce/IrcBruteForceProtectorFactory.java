package io.github.evilnet.keycloak.bruteforce;

import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jboss.logging.Logger;
import org.keycloak.common.Version;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.services.managers.BruteForceProtectorFactory;

/**
 * Installs {@link IrcBruteForceProtector}. Its order is above the default's (0), so with the jar
 * installed Keycloak picks it for {@code bruteForceProtector} without further configuration.
 */
public class IrcBruteForceProtectorFactory implements BruteForceProtectorFactory {
    public static final String ID = "irc-brute-force";

    private static final Logger log = Logger.getLogger(IrcBruteForceProtectorFactory.class);
    /** How long a login waits for an earlier one for the same slot to end before it is refused. */
    private static final long SLOT_WAIT_MILLIS = 5_000;

    /** How many clients' ignored address headers are remembered (client ids come from the realms). */
    private static final int MAX_LOGGED_CLIENTS = 1000;

    /**
     * How long a failure's write waits for another write for the same user or source; then it writes
     * anyway (the attempt has failed already: an inexact count is better than none). No longer than a
     * login waits for a slot: the waiting request holds a database connection.
     */
    private static final long WRITE_WAIT_MILLIS = 5_000;

    private final SlotLocks slots = new SlotLocks();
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
        // A Keycloak this build does not fit throws here, which stops Keycloak's start with the reason
        // named: otherwise the jar loads and every login of a protected realm fails later.
        KeycloakFit.require(Version.VERSION, KeycloakFit.problems());
        // A bad value throws here, which stops Keycloak's start with the setting named.
        Settings settings = Settings.from(config::get);
        node = new IrcBruteForceProtector.Node(settings, slots, SLOT_WAIT_MILLIS, WRITE_WAIT_MILLIS, warnedRealms,
                ignoredHeaders, unmarkedRelays);
        String shared = config.get("sharedAddresses");
        log.infof("irc-brute-force: settings shared-addresses=%s pool-factor=%d familiar-ttl=%d source-limit=%d "
                + "source-window=%d ipv6-prefix=%d",
                shared == null || shared.isBlank() ? "(none)" : shared.trim(), settings.poolFactor(),
                settings.familiarTtlSeconds(), settings.sourceLimit(), settings.sourceWindowSeconds(),
                settings.ipv6Prefix());
    }

    /** The settings, for the server info page, under the names an admin types ({@code pool-factor}). */
    @Override
    public List<ProviderConfigProperty> getConfigMetadata() {
        ProviderConfigurationBuilder builder = ProviderConfigurationBuilder.create();
        for (Settings.Described d : Settings.DESCRIBED) {
            builder.property().name(Settings.kebab(d.name())).type(d.type()).helpText(d.help()).defaultValue(d.dflt()).add();
        }
        return builder.build();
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
