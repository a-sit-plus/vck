package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import kotlinx.serialization.Contextual
import kotlinx.serialization.Serializable

/**
 * Convenience class to prevent
 * usage of the type `ByteStringWrapper<Map<String, Map<String, Any>>>` in [DeviceSigned.namespaces].
 */
@Serializable(with = NamespacedDeviceNameSpacesSerializer::class)
data class DeviceNameSpaces(
    val entries: Map<String, @Contextual DeviceSignedItemList>,
)

/**
 * Convenience class with a custom serializer ([DeviceSignedItemListSerializer]) to prevent
 * usage of the type `Map<String, Map<String, Any>>` in [DeviceNameSpaces.entries].
 */
data class DeviceSignedItemList(
    val entries: List<DeviceSignedItem>,
)

/**
 * Convenience class (getting serialized in [DeviceSignedItemListSerializer]) to prevent
 * usage of the type `List<Map<String, Any>>` in [DeviceSignedItemList.entries].
 *
 * Equal items have equal fields, the [value] compared by its encoding ([CborRaw.equals]).
 */
data class DeviceSignedItem(
    /** The data element identifier. */
    val key: String,
    /**
     * The data element value as encoded, byte for byte and with its tags, like [Item.elementValue]. Build one with
     * [ElementValue], decode one with [CborRaw.decodeAs].
     */
    val value: CborRaw,
)
