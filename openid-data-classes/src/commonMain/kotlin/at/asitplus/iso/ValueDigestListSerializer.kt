package at.asitplus.iso

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Serializes [ValueDigestList.entries] as an "inline map", `DigestIDs = { + DigestID => Digest }` with
 * `DigestID = uint` (ISO/IEC DIS 18013-5:2026, 12.3.5): [ValueDigest.key] is the map key and [ValueDigest.value] the map
 * value, in the order of the entries.
 */
object ValueDigestListSerializer : KSerializer<ValueDigestList> {

    private val delegate = MapSerializer(DigestIdSerializer, ByteArraySerializer())

    override val descriptor: SerialDescriptor = SerialDescriptor("at.asitplus.iso.ValueDigestList", delegate.descriptor)

    /** @throws SerializationException if a digest ID occurs twice */
    override fun serialize(encoder: Encoder, value: ValueDigestList) {
        val map = value.entries.associate { it.key to it.value }
        if (map.size != value.entries.size) throw SerializationException("DigestIDs must not contain a key twice")
        encoder.encodeSerializableValue(delegate, map)
    }

    /** @throws SerializationException if a digest ID is no unsigned integer up to `UInt.MAX_VALUE` */
    override fun deserialize(decoder: Decoder): ValueDigestList =
        ValueDigestList(decoder.decodeSerializableValue(delegate).map { ValueDigest(it.key, it.value) })
}
