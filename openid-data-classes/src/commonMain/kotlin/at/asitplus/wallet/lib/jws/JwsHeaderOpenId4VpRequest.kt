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
 * JOSE header of a request object, see OpenID4VP 1.0, Section 5: the members of [JwsHeaderRfc7515], and the verifier
 * attestation in `jwt` (Section 5.9.3), for a request object signed once or, over the Digital Credentials API, several
 * times (Appendix A.3.2).
 */
@Serializable
data class JwsHeaderOpenId4VpRequest(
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

    /** Verifier attestation, see OpenID4VP 1.0, Section 5.9.3. */
    @SerialName(SERIAL_NAME_VERIFIER_ATTESTATION)
    @Serializable(with = JwsCompactRawStringSerializer::class)
    val verifierAttestation: JwsCompact.Raw? = null,
) : JwsHeader {

    override fun equals(other: Any?): Boolean = this === other || other is JwsHeaderOpenId4VpRequest &&
            registeredMembersEqual(other) && verifierAttestation == other.verifierAttestation

    override fun hashCode(): Int = 31 * registeredMembersHashCode() + (verifierAttestation?.hashCode() ?: 0)

    companion object : JwsHeaderFactory<JwsHeaderOpenId4VpRequest> {
        override val headerSerializer: KSerializer<JwsHeaderOpenId4VpRequest> get() = serializer()

        override fun create(algorithm: JwsAlgorithm, type: String?, key: JwsKeyReference) =
            key.let {
                JwsHeaderOpenId4VpRequest(
                    algorithm = algorithm,
                    type = type,
                    keyId = it.keyId,
                    certificateChain = it.certificateChain,
                    jsonWebKey = it.jsonWebKey,
                    jsonWebKeySetUrl = it.jsonWebKeySetUrl,
                    verifierAttestation = (it as? JwsKeyReference.VerifierAttestation)?.attestation,
                )
            }
    }
}

/** Name of the verifier attestation member, see OpenID4VP 1.0, Section 5.9.3. */
private const val SERIAL_NAME_VERIFIER_ATTESTATION = "jwt"

/**
 * The parsed [JwsHeaderOpenId4VpRequest.verifierAttestation], not verified.
 *
 * @throws Throwable if it can not be parsed
 */
val JwsHeaderOpenId4VpRequest.verifierAttestationParsed:
        JwsCompact<JwsHeaderRfc7515, JwtPayloadVerifierAttestation>?
    get() = verifierAttestation?.typed()
