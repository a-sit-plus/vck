package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.CoseKey
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString


/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: `EncryptionParameters` of a document request (9.2.4.1), used for
 * document response encryption (11.6.4). [EncryptionParameters] is the structure of ISO/IEC 18013-7 Annex C.
 *
 * Fails for empty [recipientCertificates], or an empty chain in it (`? "recipientCertificates": [+[+Certificate]]`).
 */
@Serializable
data class DocResponseEncryptionParameters(
    /** Public key of the recipient, to which the documents are encrypted. */
    @SerialName("recipientPublicKey")
    val recipientPublicKey: CoseKey,
    /** Chosen by the recipient, to bind the encrypted response and the mdoc authentication in it to this request. */
    @ByteString
    @SerialName("nonce")
    val nonce: ByteArray? = null,
    /**
     * Certificate chains of the recipient, e.g. under several trust anchors. Each contains DER-encoded certificates,
     * starting with the end-entity certificate, which has to certify the [recipientPublicKey].
     */
    @ByteString
    @SerialName("recipientCertificates")
    val recipientCertificates: List<List<ByteArray>>? = null,
    /**
     * Position of another document request in [DeviceRequest.docRequests], starting from 0, whose response should be
     * sourced from the same documents.
     */
    @SerialName("matchSameDocuments")
    val matchSameDocuments: UInt? = null,
) {
    init {
        require(recipientCertificates == null || recipientCertificates.isNotEmpty()) {
            "recipientCertificates must not be empty if present"
        }
        require(recipientCertificates.orEmpty().none { it.isEmpty() }) {
            "A certificate chain of recipientCertificates is empty"
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as DocResponseEncryptionParameters

        if (recipientPublicKey != other.recipientPublicKey) return false
        if (!nonce.contentEquals(other.nonce)) return false
        if (!recipientCertificates.contentEqualsChainwise(other.recipientCertificates)) return false
        if (matchSameDocuments != other.matchSameDocuments) return false

        return true
    }

    override fun hashCode(): Int {
        var result = recipientPublicKey.hashCode()
        result = 31 * result + nonce.contentHashCode()
        result = 31 * result + (recipientCertificates?.fold(1) { acc, chain ->
            chain.fold(31 * acc + chain.size) { chainAcc, arr -> 31 * chainAcc + arr.contentHashCode() }
        } ?: 0)
        result = 31 * result + (matchSameDocuments?.hashCode() ?: 0)
        return result
    }
}

private fun List<List<ByteArray>>?.contentEqualsChainwise(other: List<List<ByteArray>>?): Boolean =
    if (this == null || other == null) this === other
    else size == other.size && indices.all { this[it].contentEqualsElementwise(other[it]) }
