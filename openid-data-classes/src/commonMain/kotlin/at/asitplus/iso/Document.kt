package at.asitplus.iso

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for mdoc request (8.3.2.1.2.1)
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
) {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Document) return false

        if (docType != other.docType) return false
        if (issuerSigned != other.issuerSigned) return false
        if (deviceSigned != other.deviceSigned) return false
        if (errors != other.errors) return false

        return true
    }

    override fun hashCode(): Int {
        var result = docType.hashCode()
        result = 31 * result + issuerSigned.hashCode()
        result = 31 * result + (deviceSigned?.hashCode() ?: 0)
        result = 31 * result + (errors?.hashCode() ?: 0)
        return result
    }

}