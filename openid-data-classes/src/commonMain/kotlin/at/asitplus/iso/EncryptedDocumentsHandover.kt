package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborArray
import kotlinx.serialization.cbor.CborTag.CBOR_ENCODED_DATA
import kotlinx.serialization.cbor.ValueTags

/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: Handover of document response encryption (11.7.1)
 *
 * ```
 * EncryptedDocumentsHandover = [
 *     "encryptedDocuments",
 *     OriginalSessionTranscriptHash,
 *     EncryptionParametersBytes
 * ]
 * ```
 */
@Serializable
@CborArray
data class EncryptedDocumentsHandover(
    /** Should be set to `encryptedDocuments`. */
    val type: String,
    /**
     * The hash of the `SessionTranscriptBytes` that would have been used without document response encryption, with
     * SHA-256 for cipher suite 1.
     */
    @ByteString
    val originalSessionTranscriptHash: ByteArray,
    /** The [DocRequestInfo.docResponseEncryption] of the document request, as received. */
    @ValueTags(CBOR_ENCODED_DATA)
    val encryptionParameters: ByteStringWrapper<DocResponseEncryptionParameters>,
) {
    init {
        require(type == TYPE_ENCRYPTED_DOCUMENTS)
    }

    constructor(
        originalSessionTranscriptHash: ByteArray,
        encryptionParameters: ByteStringWrapper<DocResponseEncryptionParameters>,
    ) : this(TYPE_ENCRYPTED_DOCUMENTS, originalSessionTranscriptHash, encryptionParameters)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EncryptedDocumentsHandover) return false

        if (type != other.type) return false
        if (!originalSessionTranscriptHash.contentEquals(other.originalSessionTranscriptHash)) return false
        if (encryptionParameters != other.encryptionParameters) return false

        return true
    }

    override fun hashCode(): Int {
        var result = type.hashCode()
        result = 31 * result + originalSessionTranscriptHash.contentHashCode()
        result = 31 * result + encryptionParameters.hashCode()
        return result
    }

    override fun toString(): String = "EncryptedDocumentsHandover(type=$type, " +
            "originalSessionTranscriptHash=${originalSessionTranscriptHash.encodeToString(Base16Strict)}, " +
            "encryptionParameters=$encryptionParameters)"

    companion object {
        const val TYPE_ENCRYPTED_DOCUMENTS = "encryptedDocuments"
    }
}
