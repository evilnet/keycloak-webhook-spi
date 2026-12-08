package io.github.evilnet.keycloak.shim.login;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;

class ShimLoginStepTest {

    private static final String STEP = "irc-credential-sync";

    private final List<String> outcomes = new ArrayList<>();

    /** A flow context that records the outcome calls and hands out a session with one working lookup. */
    private AuthenticationFlowContext contextWith(Supplier<LoginStepHook> module) {
        KeycloakSession session = (KeycloakSession) Proxy.newProxyInstance(KeycloakSession.class.getClassLoader(),
                new Class<?>[] {KeycloakSession.class}, (proxy, method, args) -> {
                    if (method.getName().equals("getProvider") && args != null && args.length == 2
                            && args[0] == LoginStepHook.class && STEP.equals(args[1])) {
                        return module.get();
                    }
                    throw new AssertionError("unexpected call: " + method);
                });
        return (AuthenticationFlowContext) Proxy.newProxyInstance(AuthenticationFlowContext.class.getClassLoader(),
                new Class<?>[] {AuthenticationFlowContext.class}, (proxy, method, args) -> {
                    if (method.getName().equals("getSession")) {
                        return session;
                    }
                    outcomes.add(method.getName());
                    return null;
                });
    }

    private static LoginStepHook hook(Consumer<AuthenticationFlowContext> body) {
        return new LoginStepHook() {
            @Override
            public void authenticate(AuthenticationFlowContext context) {
                body.accept(context);
            }

            @Override
            public void close() {
            }
        };
    }

    @Test
    void withoutTheModuleTheStepSucceeds() {
        new ShimLoginStep(STEP).authenticate(contextWith(() -> null));
        assertEquals(List.of("success"), outcomes);
    }

    @Test
    void withTheModuleTheStepIsTheModules() {
        new ShimLoginStep(STEP).authenticate(contextWith(() -> hook(c -> c.attempted())));
        assertEquals(List.of("attempted"), outcomes);   // the module decided; the shim added nothing
    }

    @Test
    void aModuleThatNoLongerLinksLetsTheLoginThrough() {
        new ShimLoginStep(STEP).authenticate(contextWith(() -> hook(c -> { throw new NoSuchMethodError("gone in this Keycloak"); })));
        assertEquals(List.of("success"), outcomes);
    }

    @Test
    void aFailedLookupOfTheModuleLetsTheLoginThrough() {
        new ShimLoginStep(STEP).authenticate(contextWith(() -> { throw new NoClassDefFoundError("module class"); }));
        assertEquals(List.of("success"), outcomes);
    }

    @Test
    void anExceptionOfTheModulesStepIsTheModulesToThrow() {
        ShimLoginStep step = new ShimLoginStep(STEP);
        AuthenticationFlowContext context = contextWith(() -> hook(c -> { throw new IllegalStateException("the module's own"); }));
        assertThrows(IllegalStateException.class, () -> step.authenticate(context));
        assertTrue(outcomes.isEmpty());
    }

    @Test
    void theStepNeedsAUserAndNothingFromThem() {
        ShimLoginStep step = new ShimLoginStep(STEP);
        assertTrue(step.requiresUser());
        assertTrue(step.configuredFor(null, null, null));
        step.action(contextWith(() -> { throw new AssertionError("never looked up on a form post"); }));
        assertEquals(List.of("success"), outcomes);
    }

    @Test
    void theFactoriesCarryTheIdsARealmsFlowsName() {
        AccountStateStepFactory state = new AccountStateStepFactory();
        CredentialSyncStepFactory sync = new CredentialSyncStepFactory();
        assertEquals("irc-account-state", state.getId());
        assertEquals("irc-credential-sync", sync.getId());
        assertNull(state.getReferenceCategory());
        assertEquals("irc-scram-sha256", sync.getReferenceCategory());
        for (Requirement r : new Requirement[] {Requirement.REQUIRED, Requirement.DISABLED}) {
            assertTrue(List.of(state.getRequirementChoices()).contains(r));
            assertTrue(List.of(sync.getRequirementChoices()).contains(r));
        }
        assertFalse(state.isConfigurable());
        assertFalse(sync.isUserSetupAllowed());
    }

    @Test
    void theModuleNamesTheOtherCredentialTypesTheAccountPageLists() {
        assertEquals(Set.of(), CredentialSyncStepFactory.optionalCategories(null));
        LoginStepHookFactory module = new LoginStepHookFactory() {
            @Override public LoginStepHook create(KeycloakSession session) { return null; }
            @Override public void init(org.keycloak.Config.Scope config) { }
            @Override public void postInit(org.keycloak.models.KeycloakSessionFactory factory) { }
            @Override public void close() { }
            @Override public String getId() { return STEP; }
            @Override public Set<String> optionalReferenceCategories() { return Set.of("irc-ecdsa-pubkey"); }
        };
        assertEquals(Set.of("irc-ecdsa-pubkey"), CredentialSyncStepFactory.optionalCategories(module));
    }
}
