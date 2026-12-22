package at.asitplus.iso

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Serializes [ItemsRequestList.entries] as an "inline map", `DataElements = { + DataElementIdentifier =>
 * IntentToRetain }` (ISO/IEC DIS 18013-5:2026, 10.2.3): [SingleItemsRequest.dataElementIdentifier] is the map key and
 * [SingleItemsRequest.intentToRetain] the map value, in the order of the entries.
 */
object ItemsRequestListSerializer : KSerializer<ItemsRequestList> {

    private val delegate = MapSerializer(String.serializer(), Boolean.serializer())

    override val descriptor: SerialDescriptor = SerialDescriptor("at.asitplus.iso.ItemsRequestList", delegate.descriptor)

    /** @throws SerializationException if a data element identifier occurs twice */
    override fun serialize(encoder: Encoder, value: ItemsRequestList) {
        val map = value.entries.associate { it.dataElementIdentifier to it.intentToRetain }
        if (map.size != value.entries.size) throw SerializationException("DataElements must not contain a key twice")
        encoder.encodeSerializableValue(delegate, map)
    }

    override fun deserialize(decoder: Decoder): ItemsRequestList =
        ItemsRequestList(decoder.decodeSerializableValue(delegate).map { SingleItemsRequest(it.key, it.value) })
}
