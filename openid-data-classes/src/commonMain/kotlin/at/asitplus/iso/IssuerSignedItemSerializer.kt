package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_DIGEST_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_ID
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_ELEMENT_VALUE
import at.asitplus.iso.IssuerSignedItem.Companion.PROP_RANDOM
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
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
import net.orandja.obor.data.CborMap
import net.orandja.obor.data.CborText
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
            is LocalDate -> listOf(ValueTags(1004uL))
            is Instant -> listOf(ValueTags(0uL))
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
        val entries = decoder.decodeCborRaw().entriesByTextKey("IssuerSignedItem")
        val elementIdInPayload = entries[PROP_ELEMENT_ID]?.text()
        if (elementIdentifier.isNotBlank() && elementIdInPayload != null && elementIdentifier != elementIdInPayload)
            throw IllegalArgumentException("Element identifier mismatch")
        val parsedElementId = elementIdInPayload ?: elementIdentifier.takeIf { it.isNotBlank() }
        return IssuerSignedItem(
            digestId = entries[PROP_DIGEST_ID]?.long()?.toUInt() ?: 0U,
            random = entries[PROP_RANDOM]?.bytes()
                ?: throw IllegalArgumentException("Missing random"),
            elementIdentifier = parsedElementId
                ?: throw IllegalArgumentException("Missing element identifier"),
            elementValue = entries[PROP_ELEMENT_VALUE]?.decodeAnything(parsedElementId)
                ?: throw IllegalArgumentException("Missing element value"),
        )
    }

    private fun CborRaw.decodeAnything(elementIdentifier: String?): Any {
        if (namespace.isBlank())
            throw IllegalArgumentException("Can not decode $elementIdentifier without namespace")

        decodeRegisteredElementValue(namespace, elementIdentifier)?.let { return it }

        // These are the ones that map to different CBOR data types, the rest don't, so if it is not registered, we'll
        // lose type information
        decodePrimitiveElementValue()?.let { return it }

        // Any sensible credential implementation should have registered a custom CborCredentialSerializer
        if (type == CborRaw.Type.BYTE_STRING) return decodeGenericElementValue(bytes())

        throw IllegalArgumentException("Could not decode value for $elementIdentifier")
    }

    internal fun deserializeFromOborMap(item: CborMap): IssuerSignedItem = item.toIssuerSignedItem()

    private fun CborMap.toIssuerSignedItem(): IssuerSignedItem {
        val digestId = coseCompliantSerializer.decodeFromByteArray(
            ULong.serializer(),
            first { (it.key as CborText).value == PROP_DIGEST_ID }.value.cbor
        ).toUInt()
        val random = coseCompliantSerializer.decodeFromByteArray(
            ByteArraySerializer(),
            first { (it.key as CborText).value == PROP_RANDOM }.value.cbor
        )
        val elementId = (first { (it.key as CborText).value == PROP_ELEMENT_ID }.value as CborText)
            .value
        if (elementIdentifier.isNotBlank() && elementIdentifier != elementId) {
            throw IllegalArgumentException("Element identifier mismatch")
        }

        val elementValueContainer = first { (it.key as CborText).value == PROP_ELEMENT_VALUE }.value
        val elementValue = CborCredentialSerializer.lookupSerializer(namespace, elementId)?.let {
            catchingUnwrapped {
                coseCompliantSerializer.decodeFromByteArray(it, elementValueContainer.cbor)
            }.getOrElse {
                decodeGenericElementValue(elementValueContainer.cbor)
            }
        } ?: decodeGenericElementValue(elementValueContainer.cbor)

        return IssuerSignedItem(digestId, random, elementId, elementValue)
    }

    private fun decodeGenericElementValue(bytes: ByteArray): Any {
        catchingUnwrapped { return coseCompliantSerializer.decodeFromByteArray(LocalDate.serializer(), bytes) }
        catchingUnwrapped { return coseCompliantSerializer.decodeFromByteArray(InstantStringSerializer, bytes) }
        catchingUnwrapped { return coseCompliantSerializer.decodeFromByteArray(String.serializer(), bytes) }
        catchingUnwrapped { return coseCompliantSerializer.decodeFromByteArray(Long.serializer(), bytes) }
        catchingUnwrapped { return coseCompliantSerializer.decodeFromByteArray(Float.serializer(), bytes) }
        catchingUnwrapped { return coseCompliantSerializer.decodeFromByteArray(Double.serializer(), bytes) }
        catchingUnwrapped { return coseCompliantSerializer.decodeFromByteArray(Boolean.serializer(), bytes) }
        catchingUnwrapped { return coseCompliantSerializer.decodeFromByteArray(ByteArraySerializer(), bytes) }
        return bytes
    }

}
