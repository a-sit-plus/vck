package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.io.ByteArrayBase64UrlSerializer
import at.asitplus.signum.indispensable.io.CertificateChainBase64Serializer
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.pki.CertificateChain
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * JOSE header of the issuer-signed JWT of an SD-JWT VC: the members of [JwsHeaderRfc7515], and the type metadata in
 * `vctm` (SD-JWT VC, Section 6.3.5).
 */
@Serializable
data class JwsHeaderSdJwtVc(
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

    /** Type metadata of an SD-JWT VC, see SD-JWT VC, Section 6.3.5. */
    @SerialName(SERIAL_NAME_VC_TYPE_METADATA)
    val vcTypeMetadata: Set<String>? = null,
) : JwsHeader {

    override fun equals(other: Any?): Boolean = this === other || other is JwsHeaderSdJwtVc &&
            registeredMembersEqual(other) && vcTypeMetadata == other.vcTypeMetadata

    override fun hashCode(): Int = 31 * registeredMembersHashCode() + (vcTypeMetadata?.hashCode() ?: 0)

    companion object : JwsHeaderFactory<JwsHeaderSdJwtVc> {
        override val headerSerializer: KSerializer<JwsHeaderSdJwtVc> get() = serializer()

        override fun create(algorithm: JwsAlgorithm, type: String?, key: JwsKeyReference) =
            key.requireCarriedBy("JwsHeaderSdJwtVc").let {
                JwsHeaderSdJwtVc(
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

/** Name of the type metadata member, see SD-JWT VC, Section 6.3.5. */
private const val SERIAL_NAME_VC_TYPE_METADATA = "vctm"
