package at.asitplus.iso

import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/** Serializes [ZkSignedList.entries] as a list of [ZkSignedItem]s, see [ZkSignedItemSerializer]. */
object ZkSignedListSerializer : KSerializer<ZkSignedList> {

    /** Returns this serializer, which needs no namespace. */
    @Deprecated(
        "The serializer needs no namespace",
        ReplaceWith("ZkSignedListSerializer"),
        level = DeprecationLevel.WARNING,
    )
    @Suppress("UNUSED_PARAMETER")
    operator fun invoke(namespace: String): ZkSignedListSerializer = this

    private val delegate = ListSerializer(ZkSignedItemSerializer)

    override val descriptor: SerialDescriptor = delegate.descriptor

    override fun serialize(encoder: Encoder, value: ZkSignedList) {
        encoder.encodeSerializableValue(delegate, value.entries)
    }

    override fun deserialize(decoder: Decoder): ZkSignedList =
        ZkSignedList(decoder.decodeSerializableValue(delegate).toList())
}
