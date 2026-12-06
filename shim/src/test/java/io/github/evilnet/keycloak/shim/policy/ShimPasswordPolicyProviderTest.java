package io.github.evilnet.keycloak.shim.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.policy.PasswordPolicyConfigException;
import org.keycloak.policy.PasswordPolicyProvider;

class ShimPasswordPolicyProviderTest {

    private static <T> T stub(Class<T> type) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (p, m, a) -> null));
    }

    /** A session whose only working method is getProvider(ScramPolicyHook.class, "module"). */
    private static KeycloakSession sessionWith(Supplier<ScramPolicyHook> module) {
        return (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                new Class<?>[] {KeycloakSession.class}, (proxy, method, args) -> {
                    if (method.getName().equals("getProvider") && args != null && args.length == 2
                            && args[0] == ScramPolicyHook.class && ScramPolicyHook.MODULE.equals(args[1])) {
                        return module.get();
                    }
                    throw new AssertionError("unexpected call: " + method);
                });
    }

    private static ScramPolicyHook hook(Runnable onPasswordSet, List<Object[]> calls) {
        return new ScramPolicyHook() {
            @Override
            public void passwordSet(RealmModel realm, UserModel user, String password) {
                calls.add(new Object[] {realm, user, password});
                onPasswordSet.run();
            }

            @Override
            public void close() {
            }
        };
    }

    private final RealmModel realm = stub(RealmModel.class);
    private final UserModel user = stub(UserModel.class);

    @Test
    void withoutTheModuleAPasswordIsAcceptedAndNothingElseHappens() {
        ShimPasswordPolicyProvider policy = new ShimPasswordPolicyProvider(sessionWith(() -> null));
        assertNull(policy.validate(realm, user, "secret"));
    }

    @Test
    void withTheModuleThePasswordSetIsHandedToIt() {
        List<Object[]> calls = new ArrayList<>();
        ShimPasswordPolicyProvider policy = new ShimPasswordPolicyProvider(sessionWith(() -> hook(() -> { }, calls)));
        assertNull(policy.validate(realm, user, "secret"));
        assertEquals(1, calls.size());
        assertSame(realm, calls.get(0)[0]);
        assertSame(user, calls.get(0)[1]);
        assertEquals("secret", calls.get(0)[2]);
    }

    @Test
    void aModuleThatThrowsDoesNotRefuseThePassword() {
        List<Object[]> calls = new ArrayList<>();
        ShimPasswordPolicyProvider policy = new ShimPasswordPolicyProvider(
                sessionWith(() -> hook(() -> { throw new IllegalStateException("boom"); }, calls)));
        assertNull(policy.validate(realm, user, "secret"));
        assertEquals(1, calls.size());
    }

    @Test
    void aModuleThatNoLongerLinksDoesNotRefuseThePassword() {
        List<Object[]> calls = new ArrayList<>();
        ShimPasswordPolicyProvider policy = new ShimPasswordPolicyProvider(
                sessionWith(() -> hook(() -> { throw new NoSuchMethodError("gone in this Keycloak"); }, calls)));
        assertNull(policy.validate(realm, user, "secret"));
        assertEquals(1, calls.size());
    }

    @Test
    void aFailedLookupOfTheModuleDoesNotRefuseThePassword() {
        ShimPasswordPolicyProvider policy = new ShimPasswordPolicyProvider(
                sessionWith(() -> { throw new NoClassDefFoundError("module class"); }));
        assertNull(policy.validate(realm, user, "secret"));
    }

    @Test
    void aPasswordWithoutAUserIsAcceptedAndNotHandedOn() {
        ShimPasswordPolicyProvider policy = new ShimPasswordPolicyProvider(
                sessionWith(() -> { throw new AssertionError("the module must not be looked up"); }));
        assertNull(policy.validate("someone", "secret"));
    }

    @Test
    void theConfigurationIsTheIterationCount() {
        ShimPasswordPolicyProvider policy = new ShimPasswordPolicyProvider(sessionWith(() -> null));
        assertEquals(4096, policy.parseConfig(null));
        assertEquals(4096, policy.parseConfig(" "));
        assertEquals(4096, policy.parseConfig("4096"));
        assertEquals(600000, policy.parseConfig(" 600000 "));
        assertEquals(10_000_000, policy.parseConfig("10000000"));
        for (String bad : new String[] {"4095", "10000001", "0", "-1", "many", "4096.5"}) {
            assertThrows(PasswordPolicyConfigException.class, () -> policy.parseConfig(bad), bad);
        }
        ShimPasswordPolicyProviderFactory factory = new ShimPasswordPolicyProviderFactory();
        assertEquals("scramSha256", factory.getId());
        assertEquals(PasswordPolicyProvider.INT_CONFIG_TYPE, factory.getConfigType());
        assertEquals("4096", factory.getDefaultConfigValue());
    }
}
