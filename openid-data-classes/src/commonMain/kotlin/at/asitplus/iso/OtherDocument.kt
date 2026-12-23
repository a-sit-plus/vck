package at.asitplus.iso

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString

/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: Document of another format than an mdoc (9.3.6)
 *
 * Fails for empty [docRequestIds] (`? "docRequestIds": [+DocRequestId]`).
 */
@Serializable
data class OtherDocument(
    /** The [DocRequestInfo.docFormat] of the request, e.g. [DocRequestInfo.DOC_FORMAT_SD_JWT]. */
    @SerialName("docFormat")
    val docFormat: String,
    /**
     * The document, as its format defines it: for [DocRequestInfo.DOC_FORMAT_SD_JWT], the compact serialization of the
     * SD-JWT presentation, compressed with DEFLATE (RFC 1951) in the ZLIB format (RFC 1950) (Annex H.2).
     */
    @SerialName("data")
    @ByteString
    val data: ByteArray,
    /**
     * Positions of the document requests in [DeviceRequest.docRequests] this document satisfies, starting from 0.
     * Mandatory in a [DeviceResponse] of version 1.1, and recommended in one of version 1.0.
     */
    @SerialName("docRequestIds")
    val docRequestIds: List<UInt>? = null,
) {
    init {
        require(docRequestIds == null || docRequestIds.isNotEmpty()) { "docRequestIds must not be empty if present" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is OtherDocument) return false

        if (docFormat != other.docFormat) return false
        if (!data.contentEquals(other.data)) return false
        if (docRequestIds != other.docRequestIds) return false

        return true
    }

    override fun hashCode(): Int {
        var result = docFormat.hashCode()
        result = 31 * result + data.contentHashCode()
        result = 31 * result + (docRequestIds?.hashCode() ?: 0)
        return result
    }
}
