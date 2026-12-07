package io.github.evilnet.keycloak.bruteforce;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import org.keycloak.models.RealmModel;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.utils.StringUtil;

/**
 * Whether this Keycloak has the interface the module was built against.
 *
 * <p>The module implements an internal SPI and is built for one Keycloak version. On another
 * version the jar still loads, and then fails at the first login: a method of the provider
 * interface that the module does not implement, or a Keycloak method it calls that is not there,
 * is a linkage error in the middle of a login, and every login of a protected realm answers 500.
 * So the factory checks at start, and a misfit stops Keycloak's start with the reason named.</p>
 */
final class KeycloakFit {

    private KeycloakFit() {
    }

    /** What does not fit in the Keycloak now running; empty when the module fits. */
    static List<String> problems() {
        List<String> problems = new ArrayList<>(unimplemented(BruteForceProtector.class, IrcBruteForceProtector.class));
        // Keycloak methods the module calls that older versions do not have.
        problems.addAll(missing(RealmModel.class, "getMaxSecondaryAuthFailures"));
        problems.addAll(missing(StringUtil.class, "removeControlCharacters", String.class));
        return problems;
    }

    /** The methods of {@code spi} without a body that {@code implementation} does not implement. */
    static List<String> unimplemented(Class<?> spi, Class<?> implementation) {
        List<String> problems = new ArrayList<>();
        for (Method method : spi.getMethods()) {
            if (!Modifier.isAbstract(method.getModifiers())) {
                continue;
            }
            try {
                Method own = implementation.getMethod(method.getName(), method.getParameterTypes());
                if (Modifier.isAbstract(own.getModifiers())) {
                    problems.add(signature(spi, method.getName(), method.getParameterTypes()) + " is not implemented");
                }
            } catch (NoSuchMethodException e) {
                problems.add(signature(spi, method.getName(), method.getParameterTypes()) + " is not implemented");
            }
        }
        problems.sort(null);
        return problems;
    }

    /** A one-entry list naming the method when {@code type} does not have it. */
    static List<String> missing(Class<?> type, String name, Class<?>... parameters) {
        try {
            type.getMethod(name, parameters);
            return List.of();
        } catch (NoSuchMethodException e) {
            return List.of(signature(type, name, parameters) + " does not exist");
        }
    }

    /** Throws, naming the version and every problem, unless there is none. */
    static void require(String keycloakVersion, List<String> problems) {
        if (!problems.isEmpty()) {
            throw new IllegalStateException("irc-brute-force does not fit Keycloak " + keycloakVersion
                    + " (it is built for another version): " + String.join("; ", problems)
                    + ". Remove the jar, or install the build made for this version");
        }
    }

    private static String signature(Class<?> type, String name, Class<?>[] parameters) {
        return type.getSimpleName() + "." + name + "("
                + Arrays.stream(parameters).map(Class::getSimpleName).collect(Collectors.joining(", ")) + ")";
    }
}
