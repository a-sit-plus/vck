package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.ValueTags

/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: ZKP Mdoc response (9.3.4)
 *
 * Fails for empty [docRequestIds] (`? "docRequestIds" : [+ DocRequestId]`).
 */
@Serializable
data class ZkDocument (
    @SerialName("documentData")
    @ValueTags(24U)
    val zkDocumentDataBytes: ByteStringWrapper<ZkDocumentData>,
    @SerialName("proof")
    @ByteString
    val proof: ByteArray,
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
        if (other !is ZkDocument) return false

        if (zkDocumentDataBytes != other.zkDocumentDataBytes) return false
        if (!proof.contentEquals(other.proof)) return false
        if (docRequestIds != other.docRequestIds) return false

        return true
    }

    override fun hashCode(): Int {
        var result = zkDocumentDataBytes.hashCode()
        result = 31 * result + proof.contentHashCode()
        result = 31 * result + (docRequestIds?.hashCode() ?: 0)
        return result
    }
}
