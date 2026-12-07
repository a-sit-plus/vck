package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7519
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC9449
import at.asitplus.signum.indispensable.josef.JwtPayload
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * Claims of a DPoP proof, see [RFC 9449, Section 4.2](https://datatracker.ietf.org/doc/html/rfc9449#section-4.2).
 */
@Serializable
data class JwtPayloadDpop(
    @SerialName(RFC7519.JTI)
    override val jwtId: String? = null,

    /** The HTTP method of the request. */
    @SerialName(RFC9449.HTM)
    val httpMethod: String? = null,

    /** The HTTP target URI of the request, without query and fragment. */
    @SerialName(RFC9449.HTU)
    val httpTargetUrl: String? = null,

    /** Hash of the access token, when presenting one. */
    @SerialName(RFC9449.ATH)
    val accessTokenHash: String? = null,

    @SerialName(RFC7519.IAT)
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant? = null,

    /** The nonce the server provided. */
    @SerialName(RFC9449.NONCE)
    val nonce: String? = null,
) : JwtPayload {
    override val issuer: String? get() = null
    override val subject: String? get() = null
    override val audience: List<String>? get() = null
    override val notBefore: Instant? get() = null
    override val expiration: Instant? get() = null
}
