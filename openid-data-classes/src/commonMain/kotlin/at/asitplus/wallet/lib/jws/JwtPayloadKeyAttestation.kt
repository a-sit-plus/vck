package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7519
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC9449
import at.asitplus.signum.indispensable.josef.JwtClaimNames.UnregisteredClaims.DraftIetfOauthStatusList
import at.asitplus.signum.indispensable.josef.JwtClaimNames.UnregisteredClaims.EudiTs3Claims
import at.asitplus.signum.indispensable.josef.JwtPayload
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlin.time.Instant

/**
 * Claims of a key attestation, see OpenID4VCI 1.0, Appendix D.1, and EUDI TS3 WUA.
 */
@Serializable
data class JwtPayloadKeyAttestation(
    /** The attested keys. */
    @SerialName(EudiTs3Claims.ATTESTED_KEYS)
    val attestedKeys: Collection<JsonWebKey>,

    /** The attack potential resistance of the key storage, e.g. `iso_18045_high`. */
    @SerialName(EudiTs3Claims.KEY_STORAGE)
    val keyStorage: Collection<String>? = null,

    /** The attack potential resistance of the user authentication, e.g. `iso_18045_high`. */
    @SerialName(EudiTs3Claims.USER_AUTHENTICATION)
    val userAuthentication: Collection<String>? = null,

    /** A link to the certification of the key storage or the user authentication. */
    @SerialName(EudiTs3Claims.CERTIFICATION)
    val certification: String? = null,

    @SerialName(EudiTs3Claims.KEY_STORAGE_STATUS)
    val keyStorageStatus: KeyStorageStatus? = null,

    @SerialName(RFC7519.IAT)
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant,

    @SerialName(RFC7519.EXP)
    @Serializable(with = InstantLongSerializer::class)
    override val expiration: Instant? = null,

    /** The `c_nonce` the credential issuer provided. */
    @SerialName(RFC9449.NONCE)
    val nonce: String? = null,

    /** Status of the key attestation, e.g. a reference to a Token Status List, see OpenID4VCI 1.0, Appendix D.1. */
    @SerialName(DraftIetfOauthStatusList.STATUS)
    val status: JsonObject? = null,
) : JwtPayload {
    override val issuer: String? get() = null
    override val subject: String? get() = null
    override val audience: List<String>? get() = null
    override val notBefore: Instant? get() = null
    override val jwtId: String? get() = null
}

/**
 * Status of the key storage in a key attestation, see EUDI TS3 WUA.
 */
@Serializable
data class KeyStorageStatus(
    @SerialName("status")
    val status: JsonObject,

    @SerialName(RFC7519.EXP)
    @Serializable(with = InstantLongSerializer::class)
    val expiration: Instant,
)
