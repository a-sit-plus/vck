@file:OptIn(ExperimentalSerializationApi::class)

package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.signum.indispensable.cosef.CriticalHeadersSerializer
import at.asitplus.signum.indispensable.cosef.X5ChainSerializer
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborLabel

/**
 * VC-K's copy of the COSE header that Signum 3 shipped as `CoseHeader`, with every parameter and its label, see
 * [RFC 9052, Section 3.1](https://datatracker.ietf.org/doc/html/rfc9052#section-3.1) and
 * [RFC 9360](https://datatracker.ietf.org/doc/html/rfc9360) for `x5chain`.
 *
 * One instance holds the parameters of both buckets. Which of them go into the unprotected bucket is decided when
 * signing, by the `unprotectedLabels` of [at.asitplus.signum.indispensable.cosef.CoseSigner.sign1].
 */
@Serializable
data class CoseHeaderLegacy(
    @CborLabel(CoseHeader.Labels.ALGORITHM)
    @SerialName("alg")
    override val algorithm: CoseAlgorithm? = null,

    @CborLabel(CoseHeader.Labels.CRIT)
    @SerialName("crit")
    @Serializable(with = CriticalHeadersSerializer::class)
    override val crit: List<CoseIdentifier>? = null,

    @CborLabel(CoseHeader.Labels.CONTENT_TYPE)
    @SerialName("content type")
    override val contentType: CoseContentType? = null,

    @CborLabel(CoseHeader.Labels.KEY_ID)
    @SerialName("kid")
    @ByteString
    override val keyId: ByteArray? = null,

    @CborLabel(CoseHeader.Labels.IV)
    @SerialName("IV")
    @ByteString
    override val iv: ByteArray? = null,

    @CborLabel(CoseHeader.Labels.PARTIAL_IV)
    @SerialName("Partial IV")
    @ByteString
    override val partialIv: ByteArray? = null,

    @CborLabel(CoseHeader.Labels.CERTIFICATE_CHAIN)
    @SerialName("x5chain")
    @Serializable(with = X5ChainSerializer::class)
    override val certificateChain: List<ByteArray>? = null,

    @CborLabel(CoseHeader.Labels.TYPE)
    @SerialName("typ")
    override val type: CoseContentType? = null,
) : CoseHeader {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as CoseHeaderLegacy

        if (algorithm != other.algorithm) return false
        if (crit != other.crit) return false
        if (contentType != other.contentType) return false
        if (!keyId.contentEquals(other.keyId)) return false
        if (!iv.contentEquals(other.iv)) return false
        if (!partialIv.contentEquals(other.partialIv)) return false
        if (certificateChain != null) {
            if (other.certificateChain == null) return false
            if (!certificateChain.all { t -> other.certificateChain.any { it.contentEquals(t) } }) return false
            if (!other.certificateChain.all { o -> certificateChain.any { it.contentEquals(o) } }) return false
        } else if (other.certificateChain != null) return false
        if (type != other.type) return false

        return true
    }

    override fun hashCode(): Int {
        var result = algorithm?.hashCode() ?: 0
        result = 31 * result + (crit?.hashCode() ?: 0)
        result = 31 * result + (contentType?.hashCode() ?: 0)
        result = 31 * result + (keyId?.contentHashCode() ?: 0)
        result = 31 * result + (iv?.contentHashCode() ?: 0)
        result = 31 * result + (partialIv?.contentHashCode() ?: 0)
        result = 31 * result + (certificateChain?.sumOf { it.contentHashCode() } ?: 0)
        result = 31 * result + (type?.hashCode() ?: 0)
        return result
    }

    override fun toString(): String = "CoseHeaderLegacy(" +
            "algorithm=$algorithm, " +
            "crit=$crit, " +
            "contentType=$contentType, " +
            "keyId=${keyId?.encodeToString(Base16Strict)}, " +
            "iv=${iv?.encodeToString(Base16Strict)}, " +
            "partialIv=${partialIv?.encodeToString(Base16Strict)}, " +
            "certificateChain=${certificateChain?.joinToString { it.encodeToString(Base16Strict) }}, " +
            "type=$type" +
            ")"

    companion object {
        /** The label of [certificateChain], for [at.asitplus.signum.indispensable.cosef.CoseSigner.sign1]'s `unprotectedLabels`. */
        val LABEL_CERTIFICATE_CHAIN: CoseIdentifier = CoseIdentifier.Numeric(CoseHeader.Labels.CERTIFICATE_CHAIN.toInt())

        /** The label of [keyId], for [at.asitplus.signum.indispensable.cosef.CoseSigner.sign1]'s `unprotectedLabels`. */
        val LABEL_KEY_ID: CoseIdentifier = CoseIdentifier.Numeric(CoseHeader.Labels.KEY_ID.toInt())

        /** The label of [algorithm], to check that it is protected. */
        val LABEL_ALGORITHM: CoseIdentifier = CoseIdentifier.Numeric(CoseHeader.Labels.ALGORITHM.toInt())

        /** The label of [type], to check that it is protected. */
        val LABEL_TYPE: CoseIdentifier = CoseIdentifier.Numeric(CoseHeader.Labels.TYPE.toInt())
    }
}
