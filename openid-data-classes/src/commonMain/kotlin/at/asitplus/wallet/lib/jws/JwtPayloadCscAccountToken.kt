package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7519
import at.asitplus.signum.indispensable.josef.JwtPayload
import at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * Claims of the `account_token` of the CSC API, which a signature application uses to authenticate the authorization
 * request with the account of its user, with the registered claims of
 * [RFC 7519, Section 4.1](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1).
 *
 * The CSC API defines the `account_token` as a JWT, i.e. a string, while VC-K reads and writes it as a JSON object
 * of its claims. Follow-up: check this against the CSC API and the remote signing services in use.
 */
@Serializable
data class JwtPayloadCscAccountToken(
    @SerialName(RFC7519.ISS)
    override val issuer: String? = null,

    /** The account ID the signature application assigned to its user. */
    @SerialName(RFC7519.SUB)
    override val subject: String? = null,

    @SerialName(RFC7519.AUD)
    @Serializable(with = JwtAudienceSerializer::class)
    override val audience: List<String>? = null,

    @SerialName(RFC7519.NBF)
    @Serializable(with = InstantLongSerializer::class)
    override val notBefore: Instant? = null,

    @SerialName(RFC7519.IAT)
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant? = null,

    @SerialName(RFC7519.EXP)
    @Serializable(with = InstantLongSerializer::class)
    override val expiration: Instant? = null,

    @SerialName(RFC7519.JTI)
    override val jwtId: String? = null,
) : JwtPayload
