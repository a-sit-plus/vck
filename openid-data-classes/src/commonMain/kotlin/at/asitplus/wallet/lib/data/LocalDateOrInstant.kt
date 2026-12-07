package at.asitplus.wallet.lib.data

import at.asitplus.catchingUnwrapped
import at.asitplus.iso.TAG_DATE_TIME
import at.asitplus.iso.TAG_FULL_DATE
import at.asitplus.iso.decodeCborRaw
import at.asitplus.iso.encodeCborRaw
import at.asitplus.iso.taggedText
import kotlinx.datetime.LocalDate
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.CborDecoder
import kotlinx.serialization.cbor.CborEncoder
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlin.time.Instant

/**
 * Might be used for `expiry_date` or `issue_date` in EU PIDs, where issuers may put in a "tdate" or "full-date"
 */
@Serializable(with = LocalDateOrInstantSerializer::class)
sealed class LocalDateOrInstant {
    data class LocalDate(val value: kotlinx.datetime.LocalDate) : LocalDateOrInstant()
    data class Instant(val value: kotlin.time.Instant) : LocalDateOrInstant()
}

object LocalDateOrInstantSerializer : KSerializer<LocalDateOrInstant> {

    override val descriptor: SerialDescriptor =
        PrimitiveSerialDescriptor("LocalDateOrInstant", PrimitiveKind.STRING)

    /**
     * Decodes a CBOR text string by its tag, a full-date (1004) or a date-time (0), when decoding with
     * [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer]; and an untagged one, or a string in other
     * formats, e.g. JSON, by its length: a full-date has 10 characters ("1990-01-01").
     */
    override fun deserialize(decoder: Decoder): LocalDateOrInstant {
        val item = (decoder as? CborDecoder)?.let { catchingUnwrapped { it.decodeCborRaw() }.getOrNull() }
        return when {
            item == null -> decoder.decodeString().toLocalDateOrInstant()
            TAG_FULL_DATE in item.tags -> LocalDateOrInstant.LocalDate(LocalDate.parse(item.text()))
            TAG_DATE_TIME in item.tags -> LocalDateOrInstant.Instant(Instant.parse(item.text()))
            else -> item.text().toLocalDateOrInstant()
        }
    }

    private fun String.toLocalDateOrInstant(): LocalDateOrInstant =
        if (length > 10) LocalDateOrInstant.Instant(Instant.parse(this))
        else LocalDateOrInstant.LocalDate(LocalDate.parse(this))

    /**
     * Encodes a CBOR text string tagged as a full-date (1004) or a date-time (0) when encoding with
     * [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer], and a string in other formats, e.g. JSON.
     */
    override fun serialize(encoder: Encoder, value: LocalDateOrInstant) {
        val (text, tag) = when (value) {
            is LocalDateOrInstant.LocalDate -> value.value.toString() to TAG_FULL_DATE
            is LocalDateOrInstant.Instant -> value.value.toString() to TAG_DATE_TIME
        }
        if (encoder is CborEncoder && catchingUnwrapped { encoder.encodeCborRaw(taggedText(tag, text)) }.isSuccess)
            return
        encoder.encodeString(text)
    }

}
