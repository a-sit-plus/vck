package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlin.jvm.JvmInline

/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: A component of the path a data element identifier maps to in
 * [DocRequestInfo.dataElementIdentifierMapping] (9.2.4.11),
 * `DataElementPathComponent = tstr / int / null / bool / bstr`
 *
 * The document format defines which components it uses, and how to process them. A path for an SD-JWT VC consists of
 * [Text], [Integer] that is not negative, and [Null] (Annex H.2), like a claims path pointer of OpenID4VP.
 */
@Serializable(with = DataElementPathComponentSerializer::class)
sealed interface DataElementPathComponent {
    @JvmInline
    value class Text(val value: String) : DataElementPathComponent

    @JvmInline
    value class Integer(val value: Long) : DataElementPathComponent

    @JvmInline
    value class Bool(val value: Boolean) : DataElementPathComponent

    class Bytes(val value: ByteArray) : DataElementPathComponent {
        override fun equals(other: Any?): Boolean =
            this === other || (other is Bytes && value.contentEquals(other.value))

        override fun hashCode(): Int = value.contentHashCode()

        override fun toString(): String = "Bytes(value=${value.contentToString()})"
    }

    data object Null : DataElementPathComponent
}

/** Encodes a [DataElementPathComponent] as the CBOR data item it contains. CBOR only. */
object DataElementPathComponentSerializer : KSerializer<DataElementPathComponent> {
    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("at.asitplus.iso.DataElementPathComponent", PrimitiveKind.STRING)

    @OptIn(ExperimentalSerializationApi::class)
    override fun serialize(encoder: Encoder, value: DataElementPathComponent) = when (value) {
        is DataElementPathComponent.Text -> encoder.encodeString(value.value)
        is DataElementPathComponent.Integer -> encoder.encodeLong(value.value)
        is DataElementPathComponent.Bool -> encoder.encodeBoolean(value.value)
        is DataElementPathComponent.Bytes -> encoder.encodeSerializableValue(ByteArraySerializer(), value.value)
        DataElementPathComponent.Null -> encoder.encodeNull()
    }

    override fun deserialize(decoder: Decoder): DataElementPathComponent = decoder.decodeCborRaw().let {
        when (it.type) {
            CborRaw.Type.TEXT_STRING -> DataElementPathComponent.Text(it.text())
            CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> DataElementPathComponent.Integer(it.long())
            CborRaw.Type.TRUE, CborRaw.Type.FALSE -> DataElementPathComponent.Bool(it.bool())
            CborRaw.Type.BYTE_STRING -> DataElementPathComponent.Bytes(it.bytes())
            CborRaw.Type.NULL -> DataElementPathComponent.Null
            else -> throw SerializationException("A DataElementPathComponent must not be of type ${it.type}")
        }
    }
}
