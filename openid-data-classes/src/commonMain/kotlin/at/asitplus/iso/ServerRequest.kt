package at.asitplus.iso

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for Server retrieval mdoc request (8.3.2.2.2.1)
 */
@Deprecated("ISO/IEC FDIS 18013-5:2026 removed server retrieval, use device retrieval, see DeviceRequest")
@Serializable
data class ServerRequest(
    @SerialName("version")
    val version: String,
    @SerialName("token")
    val token: String,
    @Suppress("DEPRECATION")
    @SerialName("docRequests")
    val docRequests: Array<ServerItemsRequest>,
) {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ServerRequest

        if (version != other.version) return false
        return docRequests.contentEquals(other.docRequests)
    }

    override fun hashCode(): Int {
        var result = version.hashCode()
        result = 31 * result + docRequests.contentHashCode()
        return result
    }

}