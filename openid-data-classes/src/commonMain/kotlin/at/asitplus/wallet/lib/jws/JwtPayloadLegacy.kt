package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JwtPayload
import at.asitplus.signum.indispensable.josef.io.JwtAudienceSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlin.time.Instant

/**
 * VC-K's copy of the JWT claims set that Signum 3 shipped as `JsonWebToken`, with every claim and its wire name, see
 * [RFC 7519, Section 4](https://datatracker.ietf.org/doc/html/rfc7519#section-4) for the registered claims.
 *
 * Besides those, it holds the claims of DPoP ([RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449)), of client
 * attestations (OAuth 2.0 Attestation-Based Client Authentication) and of EUDI wallet instance attestations.
 */
@Serializable
data class JwtPayloadLegacy(
    @SerialName("iss")
    override val issuer: String? = null,

    @SerialName("sub")
    override val subject: String? = null,

    /**
     * The audience, see [RFC 7519, Section 4.1.3](https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3):
     * read from a single string or an array of strings, a single audience is written as a string.
     */
    @SerialName("aud")
    @Serializable(with = JwtAudienceSerializer::class)
    override val audience: List<String>? = null,

    @SerialName("challenge")
    val challenge: String? = null,

    @SerialName("nonce")
    val nonce: String? = null,

    @SerialName("nbf")
    @Serializable(with = InstantLongSerializer::class)
    override val notBefore: Instant? = null,

    @SerialName("iat")
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant? = null,

    @SerialName("exp")
    @Serializable(with = InstantLongSerializer::class)
    override val expiration: Instant? = null,

    @SerialName("jti")
    override val jwtId: String? = null,

    @SerialName("cnf")
    val confirmationClaim: ConfirmationClaim? = null,

    @SerialName("htm")
    val httpMethod: String? = null,

    @SerialName("htu")
    val httpTargetUrl: String? = null,

    @SerialName("ath")
    val accessTokenHash: String? = null,

    @SerialName("wallet_name")
    val walletName: String? = null,

    @SerialName("wallet_link")
    val walletLink: String? = null,

    @SerialName("wallet_version")
    val walletVersion: String? = null,

    @SerialName("wallet_solution_certification_information")
    val walletSolutionCertificationInformation: String? = null,

    @SerialName("client_status")
    val clientStatus: ClientStatus? = null,

    @Deprecated("TS3 WUA 1.5 removed eudi_wallet_info from Wallet Instance Attestations.")
    @SerialName("eudi_wallet_info")
    val eudiWalletInfo: EudiWalletInfo? = null,

    @Deprecated("TS3 WUA 1.5 replaced top-level status with client_status.")
    @SerialName("status")
    val status: JsonObject? = null,
) : JwtPayload

/**
 * Status of the wallet instance in a client attestation, see EUDI TS3 WUA.
 */
@Serializable
data class ClientStatus(
    @SerialName("status")
    val status: JsonObject,

    @SerialName("exp")
    @Serializable(with = InstantLongSerializer::class)
    val expiration: Instant,
)
