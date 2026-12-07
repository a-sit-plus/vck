package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7519
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC9449
import at.asitplus.signum.indispensable.josef.JwtClaimNames.UnregisteredClaims.DraftIetfOauthAttestation
import at.asitplus.signum.indispensable.josef.JwtPayload
import at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * Claims of the proof of possession of a client attestation, see OAuth 2.0 Attestation-Based Client Authentication,
 * Section 5.2.
 */
@Serializable
data class JwtPayloadClientAttestationPop(
    /** The issuer identifier of the authorization server. */
    @SerialName(RFC7519.AUD)
    @Serializable(with = JwtAudienceSerializer::class)
    override val audience: List<String>? = null,

    @SerialName(RFC7519.JTI)
    override val jwtId: String? = null,

    /** The nonce the server provided, read where an older version had no [challenge]. */
    @SerialName(RFC9449.NONCE)
    val nonce: String? = null,

    /** The challenge the server provided. */
    @SerialName(DraftIetfOauthAttestation.CHALLENGE)
    val challenge: String? = null,

    @SerialName(RFC7519.IAT)
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant? = null,

    /** The `client_id` of the client instance. */
    @SerialName(RFC7519.ISS)
    override val issuer: String? = null,

    /** The time after which the proof must not be accepted, checked if present. */
    @SerialName(RFC7519.EXP)
    @Serializable(with = InstantLongSerializer::class)
    override val expiration: Instant? = null,
) : JwtPayload {
    override val subject: String? get() = null
    override val notBefore: Instant? get() = null
}
