package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7519
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7800
import at.asitplus.signum.indispensable.josef.JwtPayload
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * Claims of a verifier attestation, see OpenID4VP 1.0, Section 5.9.3, carried in the `jwt` member of a
 * [JwsHeaderOpenId4VpRequest].
 */
@Serializable
data class JwtPayloadVerifierAttestation(
    /** The issuer of the verifier attestation, which the wallet has to trust. */
    @SerialName(RFC7519.ISS)
    override val issuer: String,

    /** The client identifier of the verifier, without the prefix `verifier_attestation:`. */
    @SerialName(RFC7519.SUB)
    override val subject: String,

    @SerialName(RFC7519.IAT)
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant? = null,

    @SerialName(RFC7519.NBF)
    @Serializable(with = InstantLongSerializer::class)
    override val notBefore: Instant? = null,

    @SerialName(RFC7519.EXP)
    @Serializable(with = InstantLongSerializer::class)
    override val expiration: Instant,

    /** The key that signs the verifier's request objects. */
    @SerialName(RFC7800.CNF)
    val confirmationClaim: ConfirmationClaim,

    /** The redirect URIs the verifier may use, see OpenID4VP 1.0, Section 5.9.3. */
    @SerialName("redirect_uris")
    val redirectUris: List<String>? = null,
) : JwtPayload {
    override val audience: List<String>? get() = null
    override val jwtId: String? get() = null
}
