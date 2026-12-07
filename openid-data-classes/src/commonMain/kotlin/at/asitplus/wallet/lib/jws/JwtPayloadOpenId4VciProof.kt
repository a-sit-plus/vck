package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7519
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC9449
import at.asitplus.signum.indispensable.josef.JwtPayload
import at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * Claims of a key proof of type `jwt` in a credential request, see OpenID4VCI 1.0, Appendix F.1. Its header is a
 * [JwsHeaderOpenId4VciProof].
 */
@Serializable
data class JwtPayloadOpenId4VciProof(
    /** The `client_id` of the client, omitted in the pre-authorized code flow for an anonymous client. */
    @SerialName(RFC7519.ISS)
    override val issuer: String? = null,

    /** The credential issuer identifier. */
    @SerialName(RFC7519.AUD)
    @Serializable(with = JwtAudienceSerializer::class)
    override val audience: List<String>? = null,

    @SerialName(RFC7519.IAT)
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant? = null,

    /** The `c_nonce` the credential issuer provided. */
    @SerialName(RFC9449.NONCE)
    val nonce: String? = null,
) : JwtPayload {
    override val subject: String? get() = null
    override val notBefore: Instant? get() = null
    override val expiration: Instant? get() = null
    override val jwtId: String? get() = null
}
