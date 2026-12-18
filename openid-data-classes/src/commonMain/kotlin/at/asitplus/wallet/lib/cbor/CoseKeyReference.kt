package at.asitplus.wallet.lib.cbor

import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.KSerializer

/**
 * How the header of a COSE message references the key that signs or MACs it: by its key ID in `kid`
 * ([RFC 9052, Section 3.1](https://datatracker.ietf.org/doc/html/rfc9052#section-3.1)), by its certificate chain in
 * `x5chain` ([RFC 9360](https://datatracker.ietf.org/doc/html/rfc9360)), by both, or by neither ([None]). A header
 * factory ([CoseHeaderFactory]) puts it into the parameters of its header.
 */
class CoseKeyReference(
    keyId: ByteArray? = null,
    certificateChain: List<ByteArray>? = null,
) {
    /** The `kid` parameter. */
    val keyId: ByteArray? = keyId?.copyOf()

    /** The `x5chain` parameter: the DER encoded certificates, the one of the key first. */
    val certificateChain: List<ByteArray>? = certificateChain?.map { it.copyOf() }

    override fun equals(other: Any?): Boolean = this === other || (other is CoseKeyReference &&
            keyId.contentEquals(other.keyId) && certificateChain.contentEquals(other.certificateChain))

    override fun hashCode(): Int = 31 * (keyId?.contentHashCode() ?: 0) + certificateChain.contentHashCode()

    override fun toString(): String = "CoseKeyReference(keyId=${keyId?.encodeToString(Base16Strict)}, " +
            "certificateChain=${certificateChain?.joinToString { it.encodeToString(Base16Strict) }})"

    companion object {
        /** No reference at all, e.g. for a device signature, whose key the mobile security object holds. */
        val None = CoseKeyReference()
    }
}

/** Creates the header [H] of a COSE message to sign or MAC, and knows how to serialize it. */
interface CoseHeaderFactory<H : CoseHeader> {
    /** Serializes the headers this factory creates. */
    val headerSerializer: KSerializer<H>

    /**
     * The header for a COSE message with [algorithm], typed [type], whose key the header references as [key].
     *
     * @throws IllegalArgumentException if [H] can not carry [type] or a parameter of [key]
     */
    fun create(algorithm: CoseAlgorithm, type: CoseContentType?, key: CoseKeyReference): H
}

/**
 * The labels of the COSE header parameters VC-K uses, see
 * [RFC 9052, Section 3.1](https://datatracker.ietf.org/doc/html/rfc9052#section-3.1), e.g. to check the
 * `unprotectedLabels` of a received message.
 */
object CoseHeaderLabels {
    /** The label of `alg`, which must be protected. */
    val ALGORITHM: CoseIdentifier = CoseIdentifier.Numeric(CoseHeader.Labels.ALGORITHM.toInt())

    /** The label of `kid`. */
    val KEY_ID: CoseIdentifier = CoseIdentifier.Numeric(CoseHeader.Labels.KEY_ID.toInt())

    /** The label of `typ`, see [RFC 9596](https://datatracker.ietf.org/doc/html/rfc9596). */
    val TYPE: CoseIdentifier = CoseIdentifier.Numeric(CoseHeader.Labels.TYPE.toInt())

    /** The label of `x5chain`, see [RFC 9360](https://datatracker.ietf.org/doc/html/rfc9360). */
    val CERTIFICATE_CHAIN: CoseIdentifier = CoseIdentifier.Numeric(CoseHeader.Labels.CERTIFICATE_CHAIN.toInt())
}

/** Whether both chains have the same certificates, in the same order, comparing them by content. */
internal fun List<ByteArray>?.contentEquals(other: List<ByteArray>?): Boolean =
    if (this == null || other == null) this === other
    else size == other.size && zip(other).all { (a, b) -> a.contentEquals(b) }

/** Hash code of a chain, consistent with [contentEquals]. */
internal fun List<ByteArray>?.contentHashCode(): Int = this?.fold(1) { acc, it -> 31 * acc + it.contentHashCode() } ?: 0

/** Whether the parameters VC-K uses (`alg`, `kid`, `typ`, `x5chain`) are equal, comparing bytes by content. */
internal fun CoseHeader.parametersEqual(other: CoseHeader): Boolean =
    algorithm == other.algorithm &&
            keyId.contentEquals(other.keyId) &&
            type == other.type &&
            certificateChain.contentEquals(other.certificateChain)

/** Hash code of the parameters VC-K uses, consistent with [parametersEqual]. */
internal fun CoseHeader.parametersHashCode(): Int =
    listOf(algorithm, keyId?.contentHashCode(), type, certificateChain.contentHashCode()).hashCode()

/** The parameters VC-K uses, with bytes in hex, for the `toString` of a header named [name]. */
internal fun CoseHeader.parametersToString(name: String): String = "$name(" +
        "algorithm=$algorithm, " +
        "keyId=${keyId?.encodeToString(Base16Strict)}, " +
        "type=$type, " +
        "certificateChain=${certificateChain?.joinToString { it.encodeToString(Base16Strict) }})"
