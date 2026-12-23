package at.asitplus.iso

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: Document (9.3.3)
 *
 * Fails for empty [docRequestIds] (`? "docRequestIds" : [+ DocRequestId]`).
 */
@Serializable
data class Document(
    @SerialName("docType")
    val docType: String,
    @SerialName("issuerSigned")
    val issuerSigned: IssuerSigned,
    /**
     * Present for a key-bound mdoc, and absent for a non-key-bound one, i.e. if there is no
     * [MobileSecurityObject.deviceKeyInfo] (ISO/IEC FDIS 18013-5:2026, 9.3.3).
     */
    @SerialName("deviceSigned")
    val deviceSigned: DeviceSigned? = null,
    @SerialName("errors")
    val errors: Map<String, Map<String, Int>>? = null,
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
        if (other !is Document) return false

        if (docType != other.docType) return false
        if (issuerSigned != other.issuerSigned) return false
        if (deviceSigned != other.deviceSigned) return false
        if (errors != other.errors) return false
        if (docRequestIds != other.docRequestIds) return false

        return true
    }

    override fun hashCode(): Int {
        var result = docType.hashCode()
        result = 31 * result + issuerSigned.hashCode()
        result = 31 * result + (deviceSigned?.hashCode() ?: 0)
        result = 31 * result + (errors?.hashCode() ?: 0)
        result = 31 * result + (docRequestIds?.hashCode() ?: 0)
        return result
    }

}