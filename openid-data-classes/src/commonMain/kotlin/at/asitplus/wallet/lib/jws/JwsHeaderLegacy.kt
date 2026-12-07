package at.asitplus.wallet.lib.jws

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.io.ByteArrayBase64UrlSerializer
import at.asitplus.signum.indispensable.io.CertificateChainBase64Serializer
import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsCompactRawStringSerializer
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.JwsHeaderWrapped
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.leaf
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * VC-K's copy of the JOSE header that Signum 3 shipped as `JwsHeader`, with every member and its wire name, see
 * [RFC 7515, Section 4](https://datatracker.ietf.org/doc/html/rfc7515#section-4) for the registered members.
 *
 * Besides those, it holds the members VC-K's protocols add: the time claims `nbf`, `iat` and `exp`, the verifier
 * attestation `jwt` (OpenID4VP), the `key_attestation` (OpenID4VCI), the type metadata `vctm` (SD-JWT VC) and
 * `client_id`.
 */
@Serializable
data class JwsHeaderLegacy(
    @SerialName(JwsHeader.SerialNames.KEY_ID)
    override val keyId: String? = null,

    @SerialName(JwsHeader.SerialNames.TYPE)
    override val type: String? = null,

    @SerialName(JwsHeader.SerialNames.ALGORITHM)
    override val algorithm: JwsAlgorithm,

    @SerialName(JwsHeader.SerialNames.CONTENT_TYPE)
    override val contentType: String? = null,

    @SerialName(JwsHeader.SerialNames.CERTIFICATE_CHAIN)
    @Serializable(with = CertificateChainBase64Serializer::class)
    override val certificateChain: CertificateChain? = null,

    @SerialName(SerialNames.NOT_BEFORE)
    @Serializable(with = InstantLongSerializer::class)
    val notBefore: Instant? = null,

    @SerialName(SerialNames.ISSUED_AT)
    @Serializable(with = InstantLongSerializer::class)
    val issuedAt: Instant? = null,

    @SerialName(SerialNames.EXPIRATION)
    @Serializable(with = InstantLongSerializer::class)
    val expiration: Instant? = null,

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

    /** Verifier attestation, see OpenID4VP 1.0, Section 12. */
    @SerialName(SerialNames.ATTESTATION_JWT)
    @Serializable(with = JwsCompactRawStringSerializer::class)
    val attestationJwt: JwsCompact.Raw? = null,

    /** Key attestation, see OpenID4VCI 1.0, Appendix D. */
    @SerialName(SerialNames.KEY_ATTESTATION)
    @Serializable(with = JwsCompactRawStringSerializer::class)
    val keyAttestation: JwsCompact.Raw? = null,

    /** Type metadata of an SD-JWT VC, see SD-JWT VC, Section 6.3.5. */
    @SerialName(SerialNames.VC_TYPE_METADATA)
    val vcTypeMetadata: Set<String>? = null,

    @SerialName(SerialNames.CLIENT_ID)
    val clientId: String? = null,

    /**
     * Names of the members that a recipient must understand and process, see
     * [RFC 7515, Section 4.1.11](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.11).
     */
    @SerialName(SerialNames.CRITICAL)
    override val crit: List<String>? = null,
) : JwsHeader {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as JwsHeaderLegacy

        if (keyId != other.keyId) return false
        if (type != other.type) return false
        if (algorithm != other.algorithm) return false
        if (contentType != other.contentType) return false
        if (certificateChain != other.certificateChain) return false
        if (notBefore != other.notBefore) return false
        if (issuedAt != other.issuedAt) return false
        if (expiration != other.expiration) return false
        if (jsonWebKey != other.jsonWebKey) return false
        if (jsonWebKeySetUrl != other.jsonWebKeySetUrl) return false
        if (certificateUrl != other.certificateUrl) return false
        if (!certificateSha1Thumbprint.contentEquals(other.certificateSha1Thumbprint)) return false
        if (!certificateSha256Thumbprint.contentEquals(other.certificateSha256Thumbprint)) return false
        if (attestationJwt != other.attestationJwt) return false
        if (keyAttestation != other.keyAttestation) return false
        if (vcTypeMetadata != other.vcTypeMetadata) return false
        if (clientId != other.clientId) return false
        if (crit != other.crit) return false

        return true
    }

    override fun hashCode(): Int {
        var result = keyId?.hashCode() ?: 0
        result = 31 * result + (type?.hashCode() ?: 0)
        result = 31 * result + algorithm.hashCode()
        result = 31 * result + (contentType?.hashCode() ?: 0)
        result = 31 * result + (certificateChain?.hashCode() ?: 0)
        result = 31 * result + (notBefore?.hashCode() ?: 0)
        result = 31 * result + (issuedAt?.hashCode() ?: 0)
        result = 31 * result + (expiration?.hashCode() ?: 0)
        result = 31 * result + (jsonWebKey?.hashCode() ?: 0)
        result = 31 * result + (jsonWebKeySetUrl?.hashCode() ?: 0)
        result = 31 * result + (certificateUrl?.hashCode() ?: 0)
        result = 31 * result + (certificateSha1Thumbprint?.contentHashCode() ?: 0)
        result = 31 * result + (certificateSha256Thumbprint?.contentHashCode() ?: 0)
        result = 31 * result + (attestationJwt?.hashCode() ?: 0)
        result = 31 * result + (keyAttestation?.hashCode() ?: 0)
        result = 31 * result + (vcTypeMetadata?.hashCode() ?: 0)
        result = 31 * result + (clientId?.hashCode() ?: 0)
        result = 31 * result + (crit?.hashCode() ?: 0)
        return result
    }

    object SerialNames {
        const val NOT_BEFORE = "nbf"
        const val ISSUED_AT = "iat"
        const val EXPIRATION = "exp"
        const val ATTESTATION_JWT = "jwt"
        const val KEY_ATTESTATION = "key_attestation"
        const val VC_TYPE_METADATA = "vctm"
        const val CLIENT_ID = "client_id"
        const val CRITICAL = "crit"
    }
}

/**
 * The public key this header references for verifying the signature: the [JwsHeader.jsonWebKey], else a `did:key` in
 * [JwsHeader.keyId], else the leaf of [JwsHeader.certificateChain]. `null` if none of them yields a key.
 */
val JwsHeader.publicKey: PublicKey?
    get() = jsonWebKey?.let { catchingUnwrapped { it.toPublicKey() }.getOrNull() }
        ?: keyId?.let { catchingUnwrapped { PublicKey.fromDid(it) }.getOrNull() }
        ?: certificateChain?.leaf?.let { catchingUnwrapped { it.publicKey }.getOrNull() }

/**
 * The parsed [JwsHeaderLegacy.keyAttestation], not verified.
 *
 * @throws Throwable if it can not be parsed
 */
val JwsHeaderLegacy.keyAttestationParsed: JwsCompact<JwsHeaderLegacy, KeyAttestationJwt>?
    get() = keyAttestation?.typed()

/**
 * The parsed [JwsHeaderLegacy.attestationJwt], not verified.
 *
 * @throws Throwable if it can not be parsed
 */
val JwsHeaderLegacy.verifierAttestationParsed: JwsCompact<JwsHeaderLegacy, JwtPayloadLegacy>?
    get() = attestationJwt?.typed()

/**
 * The protected header of this JWS as [JwsHeaderLegacy], decoded without verifying the signature.
 *
 * @throws Throwable if it can not be decoded
 */
val JwsCompact.Raw.jwsHeader: JwsHeaderLegacy
    get() = JwsHeaderWrapped.fromParts(JwsHeaderLegacy.serializer(), plainProtectedHeader).header
