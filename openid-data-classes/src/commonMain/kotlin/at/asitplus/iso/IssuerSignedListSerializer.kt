package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SealedSerializationApi
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.ValueTags
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.SerialKind
import kotlinx.serialization.descriptors.StructureKind
import kotlinx.serialization.encoding.CompositeDecoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.encoding.decodeStructure
import kotlinx.serialization.encoding.encodeCollection

/**
 * Serializes [IssuerSignedList.entries] as an "inline list",
 * having serialized instances of [IssuerSignedItem] as the values.
 *
 * A decoded entry keeps the bytes of the encoded `IssuerSignedItem` as received in [ByteStringWrapper.serialized], and
 * an entry is written with these bytes, because the digests in the MSO are calculated over exactly these
 * `IssuerSignedItemBytes` (ISO/IEC 18013-5:2021, 9.1.2.5), and CBOR allows an issuer to encode an item differently
 * from this library, e.g. in another key order or with longer encodings of its lengths and integers. Only an entry
 * without bytes is encoded from its value.
 */
object IssuerSignedListSerializer : KSerializer<IssuerSignedList> {

    /** Returns this serializer, which needs no namespace. */
    @Deprecated(
        "The serializer needs no namespace",
        ReplaceWith("IssuerSignedListSerializer"),
        level = DeprecationLevel.WARNING,
    )
    @Suppress("UNUSED_PARAMETER")
    operator fun invoke(namespace: String): IssuerSignedListSerializer = this

    @OptIn(SealedSerializationApi::class)
    override val descriptor: SerialDescriptor = object : SerialDescriptor {
        @ExperimentalSerializationApi
        override val elementsCount: Int = 1

        @ExperimentalSerializationApi
        override val kind: SerialKind = StructureKind.LIST

        @ExperimentalSerializationApi
        override val serialName: String = "kotlin.collections.ArrayList"

        @ExperimentalSerializationApi
        @OptIn(ExperimentalUnsignedTypes::class)
        override fun getElementAnnotations(index: Int): List<Annotation> = listOf(ValueTags(24U))

        @ExperimentalSerializationApi
        override fun getElementDescriptor(index: Int): SerialDescriptor = Byte.serializer().descriptor

        @ExperimentalSerializationApi
        override fun getElementIndex(name: String): Int = name.toInt()

        @ExperimentalSerializationApi
        override fun getElementName(index: Int): String = index.toString()

        @ExperimentalSerializationApi
        override fun isElementOptional(index: Int): Boolean = false
    }


    override fun serialize(encoder: Encoder, value: IssuerSignedList) {
        var index = 0
        encoder.encodeCollection(descriptor, value.entries.size) {
            value.entries.forEach {
                val itemBytes = if (it.serialized.isNotEmpty()) it.serialized else it.value.serialize()
                encodeSerializableElement(descriptor, index++, ByteArraySerializer(), itemBytes)
            }
        }
    }

    private fun IssuerSignedItem.serialize(): ByteArray =
        coseCompliantSerializer.encodeToByteArray(IssuerSignedItem.serializer(), this)

    override fun deserialize(decoder: Decoder): IssuerSignedList {
        val entries = mutableListOf<ByteStringWrapper<IssuerSignedItem>>()
        decoder.decodeStructure(descriptor) {
            while (true) {
                val index = decodeElementIndex(descriptor)
                if (index == CompositeDecoder.DECODE_DONE) {
                    break
                }
                val readBytes = decoder.decodeSerializableValue(ByteArraySerializer())
                entries += ByteStringWrapper(
                    CborRaw.deserialize(readBytes).decodeAs(IssuerSignedItem.serializer()),
                    readBytes
                )
            }
        }
        return IssuerSignedList(entries)
    }
}
