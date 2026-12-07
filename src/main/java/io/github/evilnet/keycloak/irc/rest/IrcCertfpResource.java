package io.github.evilnet.keycloak.irc.rest;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import io.github.evilnet.keycloak.irc.certfp.Fingerprints;
import io.github.evilnet.keycloak.irc.certfp.IrcCertfpCredentialProvider;
import io.github.evilnet.keycloak.irc.certfp.IrcCertfpCredentialProvider.AddResult;
import io.github.evilnet.keycloak.irc.certfp.IrcCertfpCredentialProvider.Certificate;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.LinkedHashMap;
import java.util.Map;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * {@code /realms/{realm}/irc/certfp/{username}}: the IRC server adds, lists and removes a user's
 * certificates (IRCv3 {@code draft/client-cert}).  The caller needs a bearer token carrying the realm
 * role {@value #ROLE}.  This class only translates HTTP to {@link IrcCertfpCredentialProvider#add} and
 * {@link IrcCertfpCredentialProvider#remove} and back.
 *
 * <ul>
 *   <li>{@code PUT} with {@code {"sha256", "sha512", "name"}}: 201 added, 200 already present (name kept),
 *       409 {@code taken} (another user holds the certificate) or {@code name_in_use} (the user has another
 *       certificate of that name), 400 {@code bad_fingerprint} or {@code bad_name}; a success carries the entry.</li>
 *   <li>{@code DELETE .../{sha512}}: 204, or 404 {@code not_found} (also for a malformed value).</li>
 *   <li>{@code GET}: 200 {@code {"certificates": [{"sha512", "sha256", "name", "createdDate"}]}}, oldest first.</li>
 * </ul>
 * A {@code name} is replied only when {@link Fingerprints#acceptableName} accepts it, otherwise as
 * {@value Fingerprints#INVALID_NAME}: Keycloak's own label routes can store any name.
 * An unknown user, or a client's service account, is 404 {@code user_not_found}.
 *
 * <p>An add that stored a certificate and a removal that removed one record a Keycloak user event
 * ({@code UPDATE_CREDENTIAL}, {@code REMOVE_CREDENTIAL}) for the user, with the calling client, the
 * credential type and the certificate's SHA-256: the role lets its holder change how any user logs in,
 * so each use leaves a trace, and the realm's event listeners hear of it as they do of a removal on the
 * account page.</p>
 */
public class IrcCertfpResource {

    public static final String ROLE = "irc-manage-certfp";

    /** The event detail holding the certificate's SHA-256. */
    public static final String DETAIL_SHA256 = "irc_certfp_sha256";

    private static final Gson GSON = new Gson();

    private final KeycloakSession session;

    public IrcCertfpResource(KeycloakSession session) {
        this.session = session;
    }

    @PUT
    @Path("{username}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response add(@PathParam("username") String username, String body) {
        Response refused = RoleGate.refusal(session, ROLE);
        if (refused != null) {
            return refused;
        }
        RealmModel realm = session.getContext().getRealm();
        UserModel user = RoleGate.ircUser(session, realm, username);
        if (user == null) {
            return RoleGate.userNotFound();
        }
        JsonObject o = jsonObject(body);
        String sha512 = stringField(o, "sha512");
        IrcCertfpCredentialProvider certs = new IrcCertfpCredentialProvider(session);
        AddResult result = certs.add(realm, user, stringField(o, "sha256"), sha512, stringField(o, "name"));
        if (result == AddResult.ADDED) {
            record(EventType.UPDATE_CREDENTIAL, realm, user, stringField(o, "sha256"));
        }
        return switch (result) {
            case ADDED -> RoleGate.reply(Response.Status.CREATED, entry(certs, realm, user, sha512));
            case ALREADY_PRESENT -> RoleGate.reply(Response.Status.OK, entry(certs, realm, user, sha512));
            case TAKEN -> RoleGate.reply(Response.Status.CONFLICT, Map.of("error", "taken"));
            case NAME_IN_USE -> RoleGate.reply(Response.Status.CONFLICT, Map.of("error", "name_in_use"));
            case BAD_NAME -> RoleGate.reply(Response.Status.BAD_REQUEST, Map.of("error", "bad_name"));
            case BAD_FINGERPRINT -> RoleGate.reply(Response.Status.BAD_REQUEST, Map.of("error", "bad_fingerprint"));
        };
    }

    @DELETE
    @Path("{username}/{sha512}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response remove(@PathParam("username") String username, @PathParam("sha512") String sha512) {
        Response refused = RoleGate.refusal(session, ROLE);
        if (refused != null) {
            return refused;
        }
        RealmModel realm = session.getContext().getRealm();
        UserModel user = RoleGate.ircUser(session, realm, username);
        if (user == null) {
            return RoleGate.userNotFound();
        }
        IrcCertfpCredentialProvider certs = new IrcCertfpCredentialProvider(session);
        String sha256 = certs.certificates(user).stream().filter(c -> c.sha512().equals(sha512))
                .map(Certificate::sha256).findFirst().orElse(null);
        if (!certs.remove(realm, user, sha512)) {
            return RoleGate.reply(Response.Status.NOT_FOUND, Map.of("error", "not_found"));
        }
        record(EventType.REMOVE_CREDENTIAL, realm, user, sha256);
        return Response.noContent().header("Cache-Control", "no-store").build();
    }

    @GET
    @Path("{username}")
    @Produces(MediaType.APPLICATION_JSON)
    public Response list(@PathParam("username") String username) {
        Response refused = RoleGate.refusal(session, ROLE);
        if (refused != null) {
            return refused;
        }
        RealmModel realm = session.getContext().getRealm();
        UserModel user = RoleGate.ircUser(session, realm, username);
        if (user == null) {
            return RoleGate.userNotFound();
        }
        return RoleGate.reply(Response.Status.OK, Map.of("certificates",
                new IrcCertfpCredentialProvider(session).certificates(user).stream().map(IrcCertfpResource::entry).toList()));
    }

    /** Records the change as a Keycloak user event of {@code user}, made by the calling client. */
    private void record(EventType type, RealmModel realm, UserModel user, String sha256) {
        new EventBuilder(realm, session, session.getContext().getConnection())
                .event(type)
                .client(RoleGate.caller(session))
                .user(user)
                .detail(Details.CREDENTIAL_TYPE, IrcCertfpCredentialProvider.TYPE)
                .detail(DETAIL_SHA256, sha256)
                .success();
    }

    /** The certificate as stored now: the request's own user model may predate a request that ran just before it. */
    private static Map<String, Object> entry(IrcCertfpCredentialProvider certs, RealmModel realm, UserModel user, String sha512) {
        return certs.certificate(realm, user, sha512).map(IrcCertfpResource::entry).orElseThrow();
    }

    private static Map<String, Object> entry(Certificate c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sha512", c.sha512());
        m.put("sha256", c.sha256());
        m.put("name", Fingerprints.nameForReply(c.name()));
        m.put("createdDate", c.createdDate());
        return m;
    }

    private static JsonObject jsonObject(String json) {
        try {
            JsonElement e = json == null ? null : GSON.fromJson(json, JsonElement.class);
            return e != null && e.isJsonObject() ? e.getAsJsonObject() : null;
        } catch (RuntimeException e) {   // not JSON: no field is well formed
            return null;
        }
    }

    private static String stringField(JsonObject o, String name) {
        JsonElement v = o == null ? null : o.get(name);
        return v != null && v.isJsonPrimitive() && v.getAsJsonPrimitive().isString() ? v.getAsString() : null;
    }
}
