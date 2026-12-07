package at.asitplus.iso

import at.asitplus.iso.IssuerSignedItem.Companion.PROP_DIGEST_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_VALUE
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_RANDOM
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import kotlinx.datetime.LocalDate
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.ValueTags
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.encoding.CompositeEncoder
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.encoding.encodeStructure
import kotlin.time.Instant

open class IssuerSignedItemSerializer(
    private val namespace: String,
    private val elementIdentifier: String
) : KSerializer<IssuerSignedItem> {

    override val descriptor: SerialDescriptor = buildClassSerialDescriptor("IssuerSignedItem") {
        element(PROP_DIGEST_ID, Long.serializer().descriptor)
        element(PROP_RANDOM, ByteArraySerializer().descriptor)
        element(PROP_ELEMENT_ID, String.serializer().descriptor)
        element(PROP_ELEMENT_VALUE, String.serializer().descriptor)
    }

    override fun serialize(encoder: Encoder, value: IssuerSignedItem) {
        encoder.encodeStructure(descriptor) {
            encodeLongElement(descriptor, 0, value.digestId.toLong())
            encodeSerializableElement(descriptor, 1, ByteArraySerializer(), value.random)
            encodeStringElement(descriptor, 2, value.elementIdentifier)
            encodeAnything(value, 3)
        }
    }

    private fun CompositeEncoder.encodeAnything(value: IssuerSignedItem, index: Int) {
        val elementValueSerializer = buildElementValueSerializer(namespace, value.elementValue, value.elementIdentifier)
        val descriptor = buildClassSerialDescriptor("IssuerSignedItem") {
            element(PROP_DIGEST_ID, Long.serializer().descriptor)
            element(PROP_RANDOM, ByteArraySerializer().descriptor)
            element(PROP_ELEMENT_ID, String.serializer().descriptor)
            element(PROP_ELEMENT_VALUE, elementValueSerializer.descriptor, value.elementValue.annotations())
        }

        when (val it = value.elementValue) {
            is String -> encodeStringElement(descriptor, index, it)
            is Int -> encodeIntElement(descriptor, index, it)
            is Long -> encodeLongElement(descriptor, index, it)
            is Float -> encodeFloatElement(descriptor, index, it)
            is Double -> encodeDoubleElement(descriptor, index, it)
            is LocalDate -> encodeSerializableElement(descriptor, index, LocalDate.serializer(), it)
            is Instant -> encodeSerializableElement(descriptor, index, InstantStringSerializer, it)
            is Boolean -> encodeBooleanElement(descriptor, index, it)
            is ByteArray -> encodeSerializableElement(descriptor, index, ByteArraySerializer(), it)
            else -> CborCredentialSerializer.encode(namespace, value.elementIdentifier, descriptor, index, this, it)
        }
    }

    /**
     * Tags date time elements correctly,
     * see [RFC 8949 3.4.1](https://datatracker.ietf.org/doc/html/rfc8949#name-standard-date-time-string) for [Instant]
     * (or "date-time"), see [RFC 8943](https://datatracker.ietf.org/doc/html/rfc8943) for [LocalDate] (or "full-date")
     */
    @OptIn(ExperimentalUnsignedTypes::class)
    private fun Any.annotations() =
        when (this) {
            is LocalDate -> listOf(ValueTags(TAG_FULL_DATE))
            is Instant -> listOf(ValueTags(TAG_DATE_TIME))
            else -> emptyList()
        }

    private inline fun <reified T> buildElementValueSerializer(
        namespace: String,
        elementValue: T,
        elementIdentifier: String
    ) = when (elementValue) {
        is String -> String.serializer()
        is Int -> Int.serializer()
        is Long -> Long.serializer()
        is Float -> Float.serializer()
        is Double -> Double.serializer()
        is LocalDate -> LocalDate.serializer()
        is Instant -> InstantStringSerializer
        is Boolean -> Boolean.serializer()
        is ByteArray -> ByteArraySerializer()
        is Any -> CborCredentialSerializer.lookupSerializer(namespace, elementIdentifier)
            ?: error("serializer not found for $elementIdentifier, with value $elementValue")

        else -> error("serializer not found for $elementIdentifier, with value $elementValue")
    }


    override fun deserialize(decoder: Decoder): IssuerSignedItem {
        if (namespace.isBlank())
            throw IllegalArgumentException("Can not decode $elementIdentifier without namespace")
        return deserialize(decoder.decodeCborRaw())
    }

    /**
     * Decodes the `IssuerSignedItem` [item], e.g. one of an [IssuerSignedList], see [IssuerSignedListSerializer].
     *
     * Decodes the element value with the serializer registered in [CborCredentialSerializer] for [namespace] and the
     * element identifier, or else by its CBOR type and tags, e.g. a text string tagged as a full-date (1004) as a
     * [LocalDate], see [decodeByCborType]. Values of other types without a registered serializer, e.g. maps, are kept
     * as their encoded bytes.
     */
    internal fun deserialize(item: CborRaw): IssuerSignedItem {
        val entries = item.entriesByTextKey("IssuerSignedItem")
        fun entry(name: String) = entries[name] ?: throw IllegalArgumentException("Missing $name")
        val elementId = entry(PROP_ELEMENT_ID).text()
        if (elementIdentifier.isNotBlank() && elementIdentifier != elementId)
            throw IllegalArgumentException("Element identifier mismatch")
        val elementValue = entry(PROP_ELEMENT_VALUE).let {
            it.decodeRegisteredElementValue(namespace, elementId) ?: it.decodeByCborType() ?: it.encoded
        }
        return IssuerSignedItem(
            digestId = entry(PROP_DIGEST_ID).decodeAs(ULong.serializer()).toUInt(),
            random = entry(PROP_RANDOM).decodeAs(ByteArraySerializer()),
            elementIdentifier = elementId,
            elementValue = elementValue,
        )
    }

}
