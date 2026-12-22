package at.asitplus.iso

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Serializes a `DigestID = uint` (ISO/IEC DIS 18013-5:2026, 12.3.5) as an unsigned integer up to `UInt.MAX_VALUE`.
 *
 * Unlike `UInt.serializer()`, which reads an `Int` and reinterprets it, it rejects a negative integer instead of reading
 * e.g. `-1` as `4294967295`.
 */
internal object DigestIdSerializer : KSerializer<UInt> {

    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("at.asitplus.iso.DigestID", PrimitiveKind.LONG)

    override fun serialize(encoder: Encoder, value: UInt) = encoder.encodeLong(value.toLong())

    /** @throws SerializationException if the digest ID is negative or beyond `UInt.MAX_VALUE` */
    override fun deserialize(decoder: Decoder): UInt {
        val value = decoder.decodeLong()
        if (value !in 0L..UInt.MAX_VALUE.toLong())
            throw SerializationException("A DigestID must be an unsigned integer up to ${UInt.MAX_VALUE}")
        return value.toUInt()
    }
}
