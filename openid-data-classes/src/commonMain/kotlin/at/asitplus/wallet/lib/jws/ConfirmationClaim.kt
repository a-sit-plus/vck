package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JweEncrypted
import at.asitplus.signum.indispensable.josef.JweEncryptedSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * The confirmation claim `cnf`, which binds a token to a key, see
 * [RFC 7800](https://datatracker.ietf.org/doc/html/rfc7800) and
 * [RFC 9449, Section 6.1](https://datatracker.ietf.org/doc/html/rfc9449#section-6.1) for `jkt`.
 */
@Serializable
data class ConfirmationClaim(
    @SerialName("jwk")
    val jsonWebKey: JsonWebKey? = null,

    @SerialName("jwe")
    @Serializable(JweEncryptedSerializer::class)
    val encryptedSymmetricKey: JweEncrypted? = null,

    @SerialName("kid")
    val keyId: String? = null,

    @SerialName("jku")
    val jsonWebKeySetUrl: String? = null,

    /** JWK SHA-256 thumbprint, see [RFC 9449, Section 6.1](https://datatracker.ietf.org/doc/html/rfc9449#section-6.1). */
    @SerialName("jkt")
    val jsonWebKeyThumbprint: String? = null,
)
