package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import kotlinx.datetime.LocalDate
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import kotlinx.serialization.cbor.CborDecoder
import kotlinx.serialization.cbor.CborEncoder
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlin.time.Instant

/**
 * Serializes a [LocalDate] as a "full-date" (ISO/IEC DIS 18013-5:2026, 13.4.2: `full-date = #6.1004(tstr)`), i.e. in
 * CBOR a text string such as `"1990-01-01"` tagged with 1004 (RFC 8943), and in other formats, e.g. JSON, a plain
 * string.
 *
 * In CBOR, it requires exactly tag 1004 on decoding, and rejects an untagged text string or one with another tag:
 * an untagged text string is no date.
 *
 * Tags are written and read with [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only. Another
 * CBOR format writes and reads a plain text string.
 */
object FullDateSerializer : KSerializer<LocalDate> {

    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("at.asitplus.iso.FullDate", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: LocalDate) =
        encoder.encodeTaggedText(TAG_FULL_DATE, value.toString())

    /** @throws SerializationException if the CBOR item is no text string tagged with 1004, or no full-date */
    override fun deserialize(decoder: Decoder): LocalDate =
        decoder.decodeTaggedText(TAG_FULL_DATE, "full-date").parsing { LocalDate.parse(it) }
}

/**
 * Serializes an [Instant] as a "tdate" (ISO/IEC DIS 18013-5:2026, 13.4.2), i.e. in CBOR a date-time text string such as
 * `"2024-01-01T10:00:00Z"` tagged with 0 (RFC 8949, 3.4.1), and in other formats, e.g. JSON, a plain string.
 *
 * It writes the string of [Instant.toString], i.e. in UTC with `Z`, and with fractional seconds only if the instant has
 * them. ISO/IEC 18013-5 does not allow fractional seconds, so issuers pass whole seconds.
 *
 * In CBOR, it requires exactly tag 0 on decoding, and rejects an untagged text string or one with another tag: an
 * untagged text string is no date.
 *
 * Tags are written and read with [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only. Another
 * CBOR format writes and reads a plain text string.
 */
object DateTimeSerializer : KSerializer<Instant> {

    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("at.asitplus.iso.DateTime", PrimitiveKind.STRING)

    override fun serialize(encoder: Encoder, value: Instant) =
        encoder.encodeTaggedText(TAG_DATE_TIME, value.toString())

    /** @throws SerializationException if the CBOR item is no text string tagged with 0, or no date-time */
    override fun deserialize(decoder: Decoder): Instant =
        decoder.decodeTaggedText(TAG_DATE_TIME, "date-time").parsing { Instant.parse(it) }
}

/** Writes [text] tagged with [tag] in CBOR, if the encoder can write a [CborRaw], and else as a plain string. */
private fun Encoder.encodeTaggedText(tag: ULong, text: String) {
    if (this is CborEncoder && catchingUnwrapped { encodeCborRaw(taggedText(tag, text)) }.isSuccess) return
    encodeString(text)
}

/**
 * Reads a text string that must carry exactly [tag] in CBOR, if the decoder can read a [CborRaw], and else a plain
 * string.
 */
private fun Decoder.decodeTaggedText(tag: ULong, name: String): String {
    val item = (this as? CborDecoder)?.let { catchingUnwrapped { it.decodeCborRaw() }.getOrNull() }
        ?: return decodeString()
    if (item.tags != listOf(tag) || item.type != CborRaw.Type.TEXT_STRING)
        throw SerializationException("A $name must be a text string with tag $tag, but is a ${item.type} with tags ${item.tags}")
    return item.text()
}

private inline fun <T> String.parsing(parse: (String) -> T): T =
    catchingUnwrapped { parse(this) }.getOrElse { throw SerializationException("Invalid date", it) }
