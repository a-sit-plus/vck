package at.asitplus.wallet.lib.jws

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.io.ByteArrayBase64UrlSerializer
import at.asitplus.signum.indispensable.io.CertificateChainBase64Serializer
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.JwsHeaderWrapped
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.leaf
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * JOSE header with exactly the registered members of
 * [RFC 7515, Section 4.1](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1), for every JWS of VC-K that needs
 * no extension member: e.g. DPoP proofs, client attestations and their proofs of possession, key binding JWTs,
 * VC-JWTs and VP-JWTs, status list tokens, access tokens, token introspection responses, signed issuer metadata,
 * JARM responses and registration certificates.
 *
 * The headers with extension members, [JwsHeaderOpenId4VciProof], [JwsHeaderOpenId4VpRequest] and
 * [JwsHeaderSdJwtVc], have these members as well.
 */
@Serializable
data class JwsHeaderRfc7515(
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

    /**
     * Names of the members that a recipient must understand and process, see
     * [RFC 7515, Section 4.1.11](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.11).
     */
    @SerialName(JWS_HEADER_CRITICAL)
    override val crit: List<String>? = null,
) : JwsHeader {

    override fun equals(other: Any?): Boolean =
        this === other || (other is JwsHeaderRfc7515 && registeredMembersEqual(other))

    override fun hashCode(): Int = registeredMembersHashCode()

    companion object : JwsHeaderFactory<JwsHeaderRfc7515> {
        override val headerSerializer: KSerializer<JwsHeaderRfc7515> get() = serializer()

        override fun create(algorithm: JwsAlgorithm, type: String?, key: JwsKeyReference) =
            key.requireCarriedBy("JwsHeaderRfc7515").let {
                JwsHeaderRfc7515(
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

/**
 * Name of the `crit` member, which `JwsHeader.SerialNames` does not have, see
 * [RFC 7515, Section 4.1.11](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.11).
 */
internal const val JWS_HEADER_CRITICAL = "crit"

/** Whether the registered members of RFC 7515 are equal, comparing the certificate thumbprints by content. */
internal fun JwsHeader.registeredMembersEqual(other: JwsHeader): Boolean =
    algorithm == other.algorithm &&
            type == other.type &&
            keyId == other.keyId &&
            contentType == other.contentType &&
            certificateChain == other.certificateChain &&
            jsonWebKey == other.jsonWebKey &&
            jsonWebKeySetUrl == other.jsonWebKeySetUrl &&
            certificateUrl == other.certificateUrl &&
            certificateSha1Thumbprint.contentEquals(other.certificateSha1Thumbprint) &&
            certificateSha256Thumbprint.contentEquals(other.certificateSha256Thumbprint) &&
            crit == other.crit

/** Hash code of the registered members of RFC 7515, consistent with [registeredMembersEqual]. */
internal fun JwsHeader.registeredMembersHashCode(): Int = listOf(
    algorithm,
    type,
    keyId,
    contentType,
    certificateChain,
    jsonWebKey,
    jsonWebKeySetUrl,
    certificateUrl,
    certificateSha1Thumbprint?.contentHashCode(),
    certificateSha256Thumbprint?.contentHashCode(),
    crit,
).hashCode()

/**
 * The public key this header references for verifying the signature: the [JwsHeader.jsonWebKey], else a `did:key` in
 * [JwsHeader.keyId], else the leaf of [JwsHeader.certificateChain]. `null` if none of them yields a key.
 */
val JwsHeader.publicKey: PublicKey?
    get() = jsonWebKey?.let { catchingUnwrapped { it.toPublicKey() }.getOrNull() }
        ?: keyId?.let { catchingUnwrapped { PublicKey.fromDid(it) }.getOrNull() }
        ?: certificateChain?.leaf?.let { catchingUnwrapped { it.publicKey }.getOrNull() }

/**
 * The protected header of this JWS as [H], decoded without verifying the signature.
 *
 * @throws Throwable if it can not be decoded
 */
inline fun <reified H : JwsHeader> JwsCompact.Raw.decodeProtectedHeader(): H =
    JwsHeaderWrapped.fromParts<H>(plainProtectedHeader).header
