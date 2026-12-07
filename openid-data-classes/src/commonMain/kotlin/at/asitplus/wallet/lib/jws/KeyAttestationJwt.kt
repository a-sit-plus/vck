package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JsonWebKey
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlin.time.Instant

/**
 * Key attestation, see OpenID4VCI 1.0, Appendix D.1, and EUDI TS3 WUA.
 */
@Serializable
data class KeyAttestationJwt(
    @SerialName("iss")
    val issuer: String? = null,

    @SerialName("sub")
    val subject: String? = null,

    @SerialName("aud")
    val audience: String? = null,

    @SerialName("nonce")
    val nonce: String? = null,

    @SerialName("nbf")
    @Serializable(with = InstantLongSerializer::class)
    val notBefore: Instant? = null,

    @SerialName("iat")
    @Serializable(with = InstantLongSerializer::class)
    val issuedAt: Instant,

    @SerialName("exp")
    @Serializable(with = InstantLongSerializer::class)
    val expiration: Instant? = null,

    @Deprecated("TS3 WUA 1.5 removed eudi_wallet_info from Key Attestations.")
    @SerialName("eudi_wallet_info")
    val eudiWalletInfo: EudiWalletInfo? = null,

    @SerialName("attested_keys")
    val attestedKeys: Collection<JsonWebKey>,

    @SerialName("key_storage")
    val keyStorage: Collection<String>? = null,

    @SerialName("user_authentication")
    val userAuthentication: Collection<String>? = null,

    @SerialName("certification")
    val certification: String? = null,

    @SerialName("key_storage_status")
    val keyStorageStatus: KeyStorageStatus? = null,

    @Deprecated("TS3 WUA 1.5 replaced top-level status with key_storage_status.")
    @SerialName("status")
    val status: JsonObject? = null,
)

/**
 * Status of the key storage in a key attestation, see EUDI TS3 WUA.
 */
@Serializable
data class KeyStorageStatus(
    @SerialName("status")
    val status: JsonObject,

    @SerialName("exp")
    @Serializable(with = InstantLongSerializer::class)
    val expiration: Instant,
)
