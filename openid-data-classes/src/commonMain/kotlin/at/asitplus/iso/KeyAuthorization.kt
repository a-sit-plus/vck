package at.asitplus.iso

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for MSO (9.1.2.4)
 *
 * The data elements the device key may sign or MAC, i.e. return in [DeviceSigned.namespaces]: "Authorizations can be
 * given for a full namespace or per data element" (ISO/IEC FDIS 18013-5:2026, 11.3.4).
 */
@Serializable
data class KeyAuthorization(
    /** The name spaces authorized with all their data elements, which must not be in [dataElements] too. */
    @SerialName("nameSpaces")
    val namespaces: Array<String>? = null,
    /** The identifiers of the authorized data elements, by name space. */
    @SerialName("dataElements")
    val dataElements: Map<String, Array<String>>? = null,
) {

    /** Whether the device key may sign or MAC the data element [elementIdentifier] of [namespace]. */
    fun isAuthorized(namespace: String, elementIdentifier: String): Boolean =
        namespaces.orEmpty().contains(namespace) ||
                dataElements?.get(namespace).orEmpty().contains(elementIdentifier)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as KeyAuthorization

        if (namespaces != null) {
            if (other.namespaces == null) return false
            if (!namespaces.contentEquals(other.namespaces)) return false
        } else if (other.namespaces != null) return false
        return dataElements.comparable() == other.dataElements.comparable()
    }

    override fun hashCode(): Int {
        var result = namespaces?.contentHashCode() ?: 0
        result = 31 * result + dataElements.comparable().hashCode()
        return result
    }

    /** Arrays are only equal if they are the same instance, lists if they have the same content. */
    private fun Map<String, Array<String>>?.comparable() = this?.mapValues { it.value.toList() }

}
