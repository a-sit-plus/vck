package at.asitplus.iso

import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsCompactRawStringSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for Server retrieval mdoc response (8.3.2.2.2.2)
 */
@Deprecated("ISO/IEC FDIS 18013-5:2026 removed server retrieval, use device retrieval, see DeviceResponse")
@Serializable
data class ServerResponse(
    @SerialName("version")
    val version: String,
    @SerialName("documents")
    val documentsJws: Array<@Serializable(JwsCompactRawStringSerializer::class) JwsCompact.Raw>,
    @SerialName("documentErrors")
    val documentErrors: Map<String, Int>? = null,
) {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ServerResponse

        if (version != other.version) return false
        if (!documentsJws.contentEquals(other.documentsJws)) return false
        return documentErrors == other.documentErrors
    }

    override fun hashCode(): Int {
        var result = version.hashCode()
        result = 31 * result + documentsJws.contentHashCode()
        result = 31 * result + (documentErrors?.hashCode() ?: 0)
        return result
    }

}