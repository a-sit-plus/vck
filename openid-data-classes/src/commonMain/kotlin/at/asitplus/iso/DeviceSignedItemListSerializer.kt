package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.mapSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.encoding.encodeStructure
import kotlin.time.Instant

/**
 * Serializes [DeviceSignedItemList.entries] as an "inline map", `DeviceSignedItems = { + DataElementIdentifier =>
 * DataElementValue }` (ISO/IEC DIS 18013-5:2026, 10.3.3), with each [DeviceSignedItem.value] byte for byte as it is.
 *
 * Works under [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only.
 */
object DeviceSignedItemListSerializer : KSerializer<DeviceSignedItemList> {

    /** Returns this serializer, which needs no namespace. */
    @Deprecated(
        "The serializer needs no namespace",
        ReplaceWith("DeviceSignedItemListSerializer"),
        level = DeprecationLevel.WARNING,
    )
    @Suppress("UNUSED_PARAMETER")
    operator fun invoke(namespace: String): DeviceSignedItemListSerializer = this

    override val descriptor: SerialDescriptor = mapSerialDescriptor(
        PrimitiveSerialDescriptor("key", PrimitiveKind.STRING),
        CborRaw.InlineSerializer.descriptor,
    )

    override fun serialize(encoder: Encoder, value: DeviceSignedItemList) {
        encoder.encodeStructure(descriptor) {
            var index = 0
            value.entries.forEach {
                encodeStringElement(descriptor, index++, it.key)
                encodeSerializableElement(descriptor, index++, CborRaw.InlineSerializer, it.value)
            }
        }
    }

    /** @throws SerializationException if this is no map, or a data element identifier is no text string */
    override fun deserialize(decoder: Decoder): DeviceSignedItemList {
        val item = decoder.decodeCborRaw()
        if (item.type != CborRaw.Type.MAP) throw SerializationException("DeviceSignedItems must be a map, but is ${item.type}")
        return DeviceSignedItemList(item.entries().map { DeviceSignedItem(it.first.text(), it.second) })
    }
}


/** De-/serializes Instants as ISO 8601 Strings */
internal object InstantStringSerializer: TransformingSerializerTemplate<Instant, String>(
    parent = String.serializer(),
    encodeAs = { it.toString() },
    decodeAs = { Instant.parse(it) }
)
