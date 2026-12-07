package at.asitplus.openid

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsTypedSerializerTemplate
import at.asitplus.signum.indispensable.josef.JwtPayload
import at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer
import at.asitplus.wallet.lib.jws.ConfirmationClaim
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import kotlinx.serialization.KSerializer
import kotlinx.serialization.KeepGeneratedSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlin.jvm.JvmInline
import kotlin.time.Instant

/**
 * [RFC 7662: OAuth 2.0 Token Introspection](https://datatracker.ietf.org/doc/html/rfc7662): Response.
 */
sealed interface TokenIntrospectionResult

@KeepGeneratedSerializer
@Serializable(with = TokenIntrospectionResponseSerializer::class)
data class TokenIntrospectionResponse(
    /**
     * REQUIRED.  Boolean indicator of whether or not the presented token
     * is currently active.  The specifics of a token's "active" state
     * will vary depending on the implementation of the authorization
     * server and the information it keeps about its tokens, but a "true"
     * value return for the "active" property will generally indicate
     * that a given token has been issued by this authorization server,
     * has not been revoked by the resource owner, and is within its
     * given time window of validity (e.g., after its issuance time and
     * before its expiration time).
     */
    @SerialName("active")
    val active: Boolean,

    /**
     * OPTIONAL. A JSON string containing a space-separated list of
     * scopes associated with this token, in the format described in
     * Section 3.3 of OAuth 2.0 [RFC6749](https://datatracker.ietf.org/doc/html/rfc6749).
     */
    @SerialName("scope")
    val scope: String? = null,

    /**
     * OPTIONAL. Client identifier for the OAuth 2.0 client that requested this token.
     */
    @SerialName("client_id")
    val clientId: String? = null,

    /**
     * OPTIONAL. Human-readable identifier for the resource owner who authorized this token.
     */
    @SerialName("username")
    val username: String? = null,

    /**
     * OPTIONAL.  Type of the token as defined in Section 5.1 of OAuth 2.0
     * [RFC6749](https://datatracker.ietf.org/doc/html/rfc6749).
     */
    @SerialName("token_type")
    val tokenType: String? = null,

    /**
     * OPTIONAL.Integer timestamp, measured in the number of seconds
     * since January 1 1970 UTC, indicating when this token will expire,
     * as defined in JWT [RFC7519](https://datatracker.ietf.org/doc/html/rfc7519).
     */
    @SerialName("exp")
    @Serializable(with = InstantLongSerializer::class)
    val expiration: Instant? = null,

    /**
     * OPTIONAL.  Integer timestamp, measured in the number of seconds
     * since January 1 1970 UTC, indicating when this token was
     * originally issued, as defined in JWT [RFC7519](https://datatracker.ietf.org/doc/html/rfc7519).
     */
    @SerialName("iat")
    @Serializable(with = InstantLongSerializer::class)
    val issuedAt: Instant? = null,

    /**
     * OPTIONAL.  Integer timestamp, measured in the number of seconds
     * since January 1 1970 UTC, indicating when this token is not to be
     * used before, as defined in JWT [RFC7519](https://datatracker.ietf.org/doc/html/rfc7519).
     */
    @SerialName("nbf")
    @Serializable(with = InstantLongSerializer::class)
    val notBefore: Instant? = null,

    /**
     * OPTIONAL.  Subject of the token, as defined in JWT [RFC7519](https://datatracker.ietf.org/doc/html/rfc7519).
     * Usually a machine-readable identifier of the resource owner who
     * authorized this token.
     */
    @SerialName("sub")
    val subject: String? = null,

    /**
     * OPTIONAL.  Service-specific string identifier or list of string
     * identifiers representing the intended audience for this token, as
     * defined in JWT [RFC7519](https://datatracker.ietf.org/doc/html/rfc7519).
     */
    @SerialName("aud")
    @Serializable(with = JwtAudienceSerializer::class)
    val audience: List<String>? = null,

    /**
     * OPTIONAL.  String representing the issuer of this token, as
     * defined in JWT [RFC7519](https://datatracker.ietf.org/doc/html/rfc7519).
     */
    @SerialName("iss")
    val issuer: String? = null,

    /**
     * OPTIONAL.  String identifier for the token, as defined in JWT
     * [RFC7519](https://datatracker.ietf.org/doc/html/rfc7519).
     */
    @SerialName("jti")
    val jwtId: String? = null,

    @SerialName("authorization_details")
    val authorizationDetails: Set<AuthorizationDetails>? = null,

    /**
     * OPTIONAL. Confirmation of the key the token is bound to
     * ([RFC 7800 3.1](https://datatracker.ietf.org/doc/html/rfc7800#section-3.1)), for a DPoP-bound token the JWK
     * SHA-256 thumbprint of the DPoP key in `jkt`
     * ([RFC 9449 6.2](https://datatracker.ietf.org/doc/html/rfc9449#section-6.2)). A resource server MUST check that
     * the DPoP proof of the request is signed with that key
     * ([RFC 9449 7.1](https://datatracker.ietf.org/doc/html/rfc9449#section-7.1)).
     */
    @SerialName("cnf")
    val confirmationClaim: ConfirmationClaim? = null,

    /**
     * Service-specific members of the response, e.g. user claims such as `given_name`, as "implementations MAY extend
     * this structure with their own service-specific response names as top-level members of this JSON object"
     * ([RFC 7662 2.2](https://datatracker.ietf.org/doc/html/rfc7662#section-2.2)).
     * Serialized as top-level members of the response by [TokenIntrospectionResponseSerializer], not under a name of
     * their own. A member that has the name of one of the properties above is not serialized; that property wins.
     * On parsing, every member that does not map to a property above ends up here; `null` if there are none.
     */
    @SerialName(TokenIntrospectionResponseSerializer.ADDITIONAL_CLAIMS)
    val additionalClaims: JsonObject? = null,

    ) : TokenIntrospectionResult

/**
 * [RFC 9701 5.](https://www.rfc-editor.org/rfc/rfc9701#section-5): The JWT response for OAuth 2.0 Token
 * Introspection, i.e. a JWT with `typ` `token-introspection+jwt`, sent as body with
 * `Content-Type: application/token-introspection+jwt`.
 *
 *
 * *Contains [Serializer] but not marked as serializable, see [at.asitplus.signum.indispensable.josef.JwsCompactRawStringSerializer]*
 */
@JvmInline
value class TokenIntrospectionJwtResponse(
    val value: JwsCompact<JwsHeaderRfc7515, TokenIntrospectionJwtPayload>
) : TokenIntrospectionResult {

    override fun toString(): String = value.toString()

    //Only necessary because we do not want to tag the class as @Serializable
    object Serializer : KSerializer<TokenIntrospectionJwtResponse> by TransformingSerializerTemplate(
        InternalTypedSerializer,
        encodeAs = { it.value },
        decodeAs = ::TokenIntrospectionJwtResponse,
    )

    private object InternalTypedSerializer :
        KSerializer<JwsCompact<JwsHeaderRfc7515, TokenIntrospectionJwtPayload>> by JwsTypedSerializerTemplate(
            JwsHeaderRfc7515.serializer(),
            TokenIntrospectionJwtPayload.serializer(),
        ).jwsCompactSerializer()

    companion object {
        operator fun invoke(jwtString: String): TokenIntrospectionJwtResponse =
            TokenIntrospectionJwtResponse(JwsCompact<JwsHeaderRfc7515, TokenIntrospectionJwtPayload>(jwtString))
    }
}

/**
 * [RFC 9701 5.](https://www.rfc-editor.org/rfc/rfc9701#section-5): Claims of the [TokenIntrospectionJwtResponse].
 * Leaves out `sub` and `exp`, as the JWT SHOULD NOT include them, so that it can not be misused as an access token.
 */
@Serializable
data class TokenIntrospectionJwtPayload(
    /** REQUIRED. The issuer identifier of the authorization server. */
    @SerialName("iss")
    override val issuer: String,

    /**
     * REQUIRED. Identifies the resource server receiving the token introspection response; a single string on the
     * wire for one audience, else an array ([RFC 7519 4.1.3](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3)).
     */
    @SerialName("aud")
    @Serializable(with = JwtAudienceSerializer::class)
    override val audience: List<String>,

    /** REQUIRED. The time when the authorization server created the introspection response. */
    @SerialName("iat")
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant,

    /**
     * REQUIRED. The members of the token introspection response ([RFC 7662 2.2](https://datatracker.ietf.org/doc/html/rfc7662#section-2.2)).
     * For an invalid, expired, revoked token, or a token not intended for the calling resource server, only
     * `active` with `false`.
     */
    @SerialName("token_introspection")
    val tokenIntrospection: TokenIntrospectionResponse,
) : JwtPayload {
    override val subject: String? get() = null
    override val notBefore: Instant? get() = null
    override val expiration: Instant? get() = null
    override val jwtId: String? get() = null
}
