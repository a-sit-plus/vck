package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.OpenIdConnectCore
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7519
import at.asitplus.signum.indispensable.josef.JwtPayload
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * Claims of the `account_token` of the CSC API, which a signature application uses to authenticate the authorization
 * request with the account of its user, see CSC API 2.0.0.2, Section 8.4.1.
 *
 * The CSC API defines the `account_token` as a JWT, i.e. a string, MACed with HS256 under the SHA-256 hash of the
 * OAuth 2.0 `client_secret`, while VC-K reads and writes it as a JSON object of its claims. Follow-up: check this
 * against the remote signing services in use.
 */
@Serializable
data class JwtPayloadCscAccountToken(
    /** The account ID the signature application assigned to its user. */
    @SerialName(RFC7519.SUB)
    override val subject: String,

    @SerialName(RFC7519.IAT)
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant,

    @SerialName(RFC7519.JTI)
    override val jwtId: String,

    /** The name of the signature application, e.g. its commercial name. */
    @SerialName(RFC7519.ISS)
    override val issuer: String? = null,

    /** The `client_id` the remote service assigned to the signature application. */
    @SerialName(OpenIdConnectCore.AZP)
    val authorizedParty: String,
) : JwtPayload {
    override val audience: List<String>? get() = null
    override val notBefore: Instant? get() = null
    override val expiration: Instant? get() = null
}
