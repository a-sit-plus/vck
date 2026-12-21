package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.encoding.encodeStructure

/**
 * Serializes a [ZkSignedItem], with its [ZkSignedItem.elementValue] byte for byte as it is.
 *
 * Works under [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only.
 */
open class ZkSignedItemSerializer(private val namespace: String) :
    KSerializer<ZkSignedItem> {

    override val descriptor: SerialDescriptor = buildClassSerialDescriptor("ZkSignedItem") {
        element(ZkSignedItem.PROP_ELEMENT_ID, String.serializer().descriptor)
        element(ZkSignedItem.PROP_ELEMENT_VALUE, CborRaw.InlineSerializer.descriptor)
    }

    override fun serialize(encoder: Encoder, value: ZkSignedItem) {
        encoder.encodeStructure(descriptor) {
            encodeStringElement(descriptor, 0, value.elementIdentifier)
            encodeSerializableElement(descriptor, 1, CborRaw.InlineSerializer, value.elementValue)
        }
    }

    override fun deserialize(decoder: Decoder): ZkSignedItem {
        val entries = decoder.decodeCborRaw().entriesByTextKey("ZkSignedItem")
        return ZkSignedItem(
            elementIdentifier = requireNotNull(entries[ZkSignedItem.PROP_ELEMENT_ID]?.text()) {
                "Missing elementIdentifier"
            },
            elementValue = requireNotNull(entries[ZkSignedItem.PROP_ELEMENT_VALUE]) { "Missing elementValue" },
        )
    }
}
