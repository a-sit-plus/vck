package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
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

    private val delegate = MapSerializer(String.serializer(), CborRaw.InlineSerializer)

    override val descriptor: SerialDescriptor =
        SerialDescriptor("at.asitplus.iso.DeviceSignedItemList", delegate.descriptor)

    /** @throws SerializationException if a data element identifier occurs twice */
    override fun serialize(encoder: Encoder, value: DeviceSignedItemList) {
        val map = value.entries.associate { it.key to it.value }
        if (map.size != value.entries.size) throw SerializationException("DeviceSignedItems must not contain a key twice")
        encoder.encodeSerializableValue(delegate, map)
    }

    /** @throws SerializationException if this is no map, or a data element identifier is no text string */
    override fun deserialize(decoder: Decoder): DeviceSignedItemList =
        DeviceSignedItemList(decoder.decodeSerializableValue(delegate).map { DeviceSignedItem(it.key, it.value) })
}


/** De-/serializes Instants as ISO 8601 Strings */
internal object InstantStringSerializer: TransformingSerializerTemplate<Instant, String>(
    parent = String.serializer(),
    encodeAs = { it.toString() },
    decodeAs = { Instant.parse(it) }
)
