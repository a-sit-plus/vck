package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7519
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7800
import at.asitplus.signum.indispensable.josef.JwtClaimNames.UnregisteredClaims.EudiTs3Claims
import at.asitplus.signum.indispensable.josef.JwtPayload
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlin.time.Instant

/**
 * Claims of a client attestation, see OAuth 2.0 Attestation-Based Client Authentication, Section 5.1, as a wallet
 * instance attestation with the claims of EUDI TS3 WUA.
 */
@Serializable
data class JwtPayloadClientAttestation(
    /** The `client_id` of the client instance. */
    @SerialName(RFC7519.SUB)
    override val subject: String? = null,

    @SerialName(RFC7519.IAT)
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant? = null,

    @SerialName(RFC7519.EXP)
    @Serializable(with = InstantLongSerializer::class)
    override val expiration: Instant? = null,

    @SerialName(EudiTs3Claims.WALLET_NAME)
    val walletName: String? = null,

    @SerialName(EudiTs3Claims.WALLET_LINK)
    val walletLink: String? = null,

    @SerialName(EudiTs3Claims.WALLET_VERSION)
    val walletVersion: String? = null,

    @SerialName(EudiTs3Claims.WALLET_SOLUTION_CERTIFICATION_INFORMATION)
    val walletSolutionCertificationInformation: String? = null,

    @SerialName(EudiTs3Claims.CLIENT_STATUS)
    val clientStatus: ClientStatus? = null,

    /** The key of the client instance, which signs the proof of possession. */
    @SerialName(RFC7800.CNF)
    val confirmationClaim: ConfirmationClaim? = null,
) : JwtPayload {
    override val issuer: String? get() = null
    override val audience: List<String>? get() = null
    override val notBefore: Instant? get() = null
    override val jwtId: String? get() = null
}

/**
 * Status of the wallet instance in a client attestation, see EUDI TS3 WUA.
 */
@Serializable
data class ClientStatus(
    @SerialName("status")
    val status: JsonObject,

    @SerialName(RFC7519.EXP)
    @Serializable(with = InstantLongSerializer::class)
    val expiration: Instant,
)
