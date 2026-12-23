package at.asitplus.iso

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString


/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: Document response encryption (9.3.5)
 *
 * Fails for empty [docRequestIds] (`"docRequestIds": [+DocRequestId]`).
 */
@Serializable
data class EncryptedDocuments(
    @SerialName("enc")
    @ByteString
    val enc: ByteArray,
    /** Contains the encrypted [EncryptedDocumentsPlaintext] structure. */
    @SerialName("cipherText")
    @ByteString
    val cipherText: ByteArray,
    /** Positions of the document requests in [DeviceRequest.docRequests] the documents satisfy, starting from 0. */
    @SerialName("docRequestIds")
    val docRequestIds: List<UInt>,
) {
    init {
        require(docRequestIds.isNotEmpty()) { "docRequestIds must not be empty" }
    }

    @Deprecated(
        "The documents can satisfy several document requests",
        ReplaceWith("EncryptedDocuments(enc, cipherText, listOf(docRequestId))"),
    )
    constructor(enc: ByteArray, cipherText: ByteArray, docRequestId: UInt) : this(enc, cipherText, listOf(docRequestId))

    /** The first of [docRequestIds]. */
    @Deprecated("The documents can satisfy several document requests", ReplaceWith("docRequestIds"))
    val docRequestId: UInt
        get() = docRequestIds.first()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EncryptedDocuments) return false

        if (!enc.contentEquals(other.enc)) return false
        if (!cipherText.contentEquals(other.cipherText)) return false
        if (docRequestIds != other.docRequestIds) return false

        return true
    }

    override fun hashCode(): Int {
        var result = enc.contentHashCode()
        result = 31 * result + cipherText.contentHashCode()
        result = 31 * result + docRequestIds.hashCode()
        return result
    }
}
