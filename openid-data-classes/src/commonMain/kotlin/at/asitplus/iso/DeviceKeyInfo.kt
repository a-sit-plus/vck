package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.CoseKey
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for MSO (9.1.2.4)
 */
@Serializable
data class DeviceKeyInfo(
    @SerialName("deviceKey")
    val deviceKey: CoseKey,
    @SerialName("keyAuthorizations")
    val keyAuthorizations: KeyAuthorization? = null,
    @SerialName("keyInfo")
    val keyInfo: Map<Int, String>? = null,
) {

    /**
     * The data elements of [deviceSigned] that [keyAuthorizations] do not authorize [deviceKey] to sign or MAC. There
     * must be none: "KeyAuthorizations shall contain all the data elements the key may sign or MAC" (ISO/IEC FDIS
     * 18013-5:2026, 11.3.4), and the reader has to verify that (ibid., 11.8.2 step 1). Without [keyAuthorizations], no
     * data element is authorized.
     */
    fun findUnauthorizedElements(deviceSigned: DeviceNameSpaces): Set<ElementReference> =
        deviceSigned.entries.flatMap { (namespace, items) ->
            items.entries
                .filterNot { keyAuthorizations?.isAuthorized(namespace, it.key) ?: false }
                .map { ElementReference(namespace, it.key) }
        }.toSet()
}
