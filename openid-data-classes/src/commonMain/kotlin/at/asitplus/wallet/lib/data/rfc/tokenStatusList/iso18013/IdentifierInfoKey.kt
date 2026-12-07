package at.asitplus.wallet.lib.data.rfc.tokenStatusList.iso18013

import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/**
 * Because the IdentifierInfo map keys may be either tstr or int we
 * need a class which keeps track of the specific key type
 */
@Serializable(with = IdentifierInfoKey.Serializer::class)
sealed class IdentifierInfoKey {
    abstract val key: Any

    data class KeyString(override val key: String) : IdentifierInfoKey()
    data class KeyInt(override val key: Int) : IdentifierInfoKey()

    object Serializer : KSerializer<IdentifierInfoKey> {
        override val descriptor: SerialDescriptor =
            PrimitiveSerialDescriptor("IdentifierInfoKey", PrimitiveKind.STRING)

        override fun serialize(encoder: Encoder, value: IdentifierInfoKey) {
            when (value) {
                is KeyString -> encoder.encodeString(value.key)
                is KeyInt -> encoder.encodeInt(value.key)
            }
        }

        /**
         * Reads an integer, or else a text string: CBOR decoders check the type of an item before they consume it, so
         * the second read starts at the same item.
         */
        override fun deserialize(decoder: Decoder): IdentifierInfoKey {
            val number = try {
                decoder.decodeLong()
            } catch (_: SerializationException) {
                return KeyString(decoder.decodeString())
            }
            if (number !in Int.MIN_VALUE..Int.MAX_VALUE)
                throw SerializationException("IdentifierInfo key $number is out of range for an Int")
            return KeyInt(number.toInt())
        }
    }
}
