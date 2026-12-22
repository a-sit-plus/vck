package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.cbor.CborDecoder
import kotlinx.serialization.cbor.CborEncoder
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Serializes a [ByteStringWrapper] as an embedded CBOR data item, `#6.24(bstr .cbor T)` (RFC 8949, 3.4.5.1), where it
 * can not be tagged with `@ValueTags(24U)`, e.g. as an element of a list: kotlinx.serialization reads value tags only
 * from the annotations of a property, and writes object tags only for structures, not for a byte string.
 *
 * Like [at.asitplus.signum.indispensable.cosef.io.ByteStringWrapperSerializer], it keeps the content of the byte string
 * in [ByteStringWrapper.serialized] on decoding, and writes it unchanged on encoding if it is not empty. It requires
 * exactly tag 24 on decoding.
 *
 * The tag is written and read with [coseCompliantSerializer] only. Other formats, e.g. JSON for stored credentials,
 * write and read the content of the byte string as a byte array, as VC-K always did.
 */
internal class EmbeddedByteStringWrapperSerializer<T>(
    private val dataSerializer: KSerializer<T>,
) : KSerializer<ByteStringWrapper<T>> {

    override val descriptor: SerialDescriptor =
        SerialDescriptor("at.asitplus.iso.Embedded<${dataSerializer.descriptor.serialName}>", CborRaw.InlineSerializer.descriptor)

    override fun serialize(encoder: Encoder, value: ByteStringWrapper<T>) {
        val bytes = value.serialized.takeIf { it.isNotEmpty() }
            ?: coseCompliantSerializer.encodeToByteArray(dataSerializer, value.value)
        if (encoder is CborEncoder && catchingUnwrapped { encoder.encodeCborRaw(CborRaw.deserialize(bytes).embedded()) }.isSuccess)
            return
        encoder.encodeSerializableValue(ByteArraySerializer(), bytes)
    }

    /** @throws SerializationException if the item is no byte string tagged with exactly 24, or does not decode */
    override fun deserialize(decoder: Decoder): ByteStringWrapper<T> {
        val item = (decoder as? CborDecoder)?.let { catchingUnwrapped { it.decodeCborRaw() }.getOrNull() }
        val content = item?.unwrapEmbedded()
            ?: CborRaw.deserialize(decoder.decodeSerializableValue(ByteArraySerializer()))
        return ByteStringWrapper(content.decodeAs(dataSerializer), content.encoded)
    }
}
