package at.asitplus.iso

import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Serializes [DeviceNameSpaces] as its [DeviceNameSpaces.entries], `DeviceNameSpaces = { * NameSpace =>
 * DeviceSignedItems }` (ISO/IEC DIS 18013-5:2026, 10.3.3), see [DeviceSignedItemListSerializer].
 */
object DeviceNameSpacesSerializer : KSerializer<DeviceNameSpaces> {

    private val delegate = MapSerializer(String.serializer(), DeviceSignedItemListSerializer)

    override val descriptor: SerialDescriptor = delegate.descriptor

    override fun serialize(encoder: Encoder, value: DeviceNameSpaces) =
        encoder.encodeSerializableValue(delegate, value.entries)

    override fun deserialize(decoder: Decoder): DeviceNameSpaces =
        DeviceNameSpaces(decoder.decodeSerializableValue(delegate))
}
