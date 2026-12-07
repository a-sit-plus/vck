package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.ByteArrayBase64UrlSerializer
import at.asitplus.signum.indispensable.io.CertificateChainBase64Serializer
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsCompactRawStringSerializer
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.signum.indispensable.pki.CertificateChain
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * JOSE header of a key proof of type `jwt` in a credential request, see OpenID4VCI 1.0, Appendix F.1: the
 * members of [JwsHeaderRfc7515], and the key attestation in `key_attestation` (Appendix D).
 */
@Serializable
data class JwsHeaderOpenId4VciProof(
    @SerialName(JwsHeader.SerialNames.ALGORITHM)
    override val algorithm: JwsAlgorithm,

    @SerialName(JwsHeader.SerialNames.TYPE)
    override val type: String? = null,

    @SerialName(JwsHeader.SerialNames.KEY_ID)
    override val keyId: String? = null,

    @SerialName(JwsHeader.SerialNames.CONTENT_TYPE)
    override val contentType: String? = null,

    @SerialName(JwsHeader.SerialNames.CERTIFICATE_CHAIN)
    @Serializable(with = CertificateChainBase64Serializer::class)
    override val certificateChain: CertificateChain? = null,

    @SerialName(JwsHeader.SerialNames.JSON_WEB_KEY)
    override val jsonWebKey: JsonWebKey? = null,

    @SerialName(JwsHeader.SerialNames.JSON_WEB_KEY_SET_URL)
    override val jsonWebKeySetUrl: String? = null,

    @SerialName(JwsHeader.SerialNames.CERTIFICATE_URL)
    override val certificateUrl: String? = null,

    @SerialName(JwsHeader.SerialNames.CERTIFICATE_SHA1_THUMBPRINT)
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    override val certificateSha1Thumbprint: ByteArray? = null,

    @SerialName(JwsHeader.SerialNames.CERTIFICATE_SHA256_THUMBPRINT)
    @Serializable(with = ByteArrayBase64UrlSerializer::class)
    override val certificateSha256Thumbprint: ByteArray? = null,

    /** See [JwsHeaderRfc7515.crit]. */
    @SerialName(JWS_HEADER_CRITICAL)
    override val crit: List<String>? = null,

    /** Key attestation, see OpenID4VCI 1.0, Appendix D. */
    @SerialName(SERIAL_NAME_KEY_ATTESTATION)
    @Serializable(with = JwsCompactRawStringSerializer::class)
    val keyAttestation: JwsCompact.Raw? = null,
) : JwsHeader {

    override fun equals(other: Any?): Boolean = this === other || other is JwsHeaderOpenId4VciProof &&
            registeredMembersEqual(other) && keyAttestation == other.keyAttestation

    override fun hashCode(): Int = 31 * registeredMembersHashCode() + (keyAttestation?.hashCode() ?: 0)

    companion object : JwsHeaderFactory<JwsHeaderOpenId4VciProof> {
        override val headerSerializer: KSerializer<JwsHeaderOpenId4VciProof> get() = serializer()

        override fun create(algorithm: JwsAlgorithm, type: String?, key: JwsKeyReference) =
            key.requireCarriedBy("JwsHeaderOpenId4VciProof").let {
                JwsHeaderOpenId4VciProof(
                    algorithm = algorithm,
                    type = type,
                    keyId = it.keyId,
                    certificateChain = it.certificateChain,
                    jsonWebKey = it.jsonWebKey,
                    jsonWebKeySetUrl = it.jsonWebKeySetUrl,
                )
            }
    }
}

/** Name of the key attestation member, see OpenID4VCI 1.0, Appendix F.1. */
private const val SERIAL_NAME_KEY_ATTESTATION = "key_attestation"

/**
 * The parsed [JwsHeaderOpenId4VciProof.keyAttestation], not verified.
 *
 * @throws Throwable if it can not be parsed
 */
val JwsHeaderOpenId4VciProof.keyAttestationParsed: JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>?
    get() = keyAttestation?.typed()
