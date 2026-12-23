package at.asitplus.iso

import io.github.z4kn4fein.semver.Version
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: Mdoc response (9.3)
 */
@Serializable
data class DeviceResponse(
    @SerialName("version")
    @Serializable(with = IsoVersionSerializer::class)
    val parsedVersion: Version,
    @SerialName("documents")
    val documents: Array<Document>? = null,
    @SerialName("zkDocuments")
    val zkDocuments: Array<ZkDocument>? = null,
    @SerialName("encryptedDocuments")
    val encryptedDocuments: Array<EncryptedDocuments>? = null,
    @SerialName("documentErrors")
    val documentErrors: Array<Map<String, Int>>? = null,
    @SerialName("status")
    val status: UInt,
    /** Documents of another format than an mdoc (9.3.6). */
    @SerialName("otherDocuments")
    val otherDocuments: Array<OtherDocument>? = null,
) {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as DeviceResponse

        if (parsedVersion != other.parsedVersion) return false
        if (documents != null) {
            if (other.documents == null) return false
            if (!documents.contentEquals(other.documents)) return false
        } else if (other.documents != null) return false
        if (zkDocuments != null) {
            if (other.zkDocuments == null) return false
            if (!zkDocuments.contentEquals(other.zkDocuments)) return false
        } else if (other.zkDocuments != null) return false
        if (encryptedDocuments != null) {
            if (other.encryptedDocuments == null) return false
            if (!encryptedDocuments.contentEquals(other.encryptedDocuments)) return false
        } else if (other.encryptedDocuments != null) return false
        if (documentErrors != null) {
            if (other.documentErrors == null) return false
            if (!documentErrors.contentEquals(other.documentErrors)) return false
        } else if (other.documentErrors != null) return false
        if (!otherDocuments.contentEquals(other.otherDocuments)) return false
        return status == other.status
    }

    override fun hashCode(): Int {
        var result = parsedVersion.hashCode()
        result = 31 * result + (documents?.contentHashCode() ?: 0)
        result = 31 * result + (zkDocuments?.contentHashCode() ?: 0)
        result = 31 * result + (encryptedDocuments?.contentHashCode() ?: 0)
        result = 31 * result + (documentErrors?.contentHashCode() ?: 0)
        result = 31 * result + status.hashCode()
        result = 31 * result + (otherDocuments?.contentHashCode() ?: 0)
        return result
    }
}
