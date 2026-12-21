package at.asitplus.iso

import at.asitplus.iso.IssuerSignedItem.Companion.PROP_DIGEST_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_VALUE
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_RANDOM
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.encoding.encodeStructure

/**
 * Serializes an [IssuerSignedItem], with its [IssuerSignedItem.elementValue] byte for byte as it is.
 *
 * Works under [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only.
 */
object IssuerSignedItemSerializer : KSerializer<IssuerSignedItem> {

    /** Returns this serializer, which needs neither a namespace nor an element identifier. */
    @Deprecated(
        "The serializer needs no namespace and no element identifier",
        ReplaceWith("IssuerSignedItemSerializer"),
        level = DeprecationLevel.WARNING,
    )
    @Suppress("UNUSED_PARAMETER")
    operator fun invoke(namespace: String, elementIdentifier: String): IssuerSignedItemSerializer = this

    override val descriptor: SerialDescriptor = buildClassSerialDescriptor("IssuerSignedItem") {
        element(PROP_DIGEST_ID, Long.serializer().descriptor)
        element(PROP_RANDOM, ByteArraySerializer().descriptor)
        element(PROP_ELEMENT_ID, String.serializer().descriptor)
        element(PROP_ELEMENT_VALUE, CborRaw.InlineSerializer.descriptor)
    }

    override fun serialize(encoder: Encoder, value: IssuerSignedItem) {
        encoder.encodeStructure(descriptor) {
            encodeLongElement(descriptor, 0, value.digestId.toLong())
            encodeSerializableElement(descriptor, 1, ByteArraySerializer(), value.random)
            encodeStringElement(descriptor, 2, value.elementIdentifier)
            encodeSerializableElement(descriptor, 3, CborRaw.InlineSerializer, value.elementValue)
        }
    }

    override fun deserialize(decoder: Decoder): IssuerSignedItem = deserialize(decoder.decodeCborRaw())

    /**
     * Decodes the `IssuerSignedItem` [item], e.g. one of an [IssuerSignedList], see [IssuerSignedListSerializer]. Keeps
     * the element value as it is encoded, see [IssuerSignedItem.elementValue].
     */
    internal fun deserialize(item: CborRaw): IssuerSignedItem {
        val entries = item.entriesByTextKey("IssuerSignedItem")
        fun entry(name: String) = entries[name] ?: throw IllegalArgumentException("Missing $name")
        return IssuerSignedItem(
            digestId = entry(PROP_DIGEST_ID).decodeAs(ULong.serializer()).toUInt(),
            random = entry(PROP_RANDOM).decodeAs(ByteArraySerializer()),
            elementIdentifier = entry(PROP_ELEMENT_ID).text(),
            elementValue = entry(PROP_ELEMENT_VALUE),
        )
    }

}
