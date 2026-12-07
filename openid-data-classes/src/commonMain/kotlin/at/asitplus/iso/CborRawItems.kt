package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import kotlinx.datetime.LocalDate
import kotlinx.serialization.SerializationException
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlin.time.Instant

/**
 * Decodes the item at the position of this decoder as a [CborRaw], byte-exact and with its tags.
 *
 * Serializers whose element types depend on other elements (e.g. the element value of an [IssuerSignedItem] depends on
 * its element identifier, which may come after it in the map) read the item like this instead of element by element,
 * because [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] requires a serializer to call
 * `decodeElementIndex` before reading an element.
 *
 * Works under [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only.
 */
internal fun Decoder.decodeCborRaw(): CborRaw = decodeSerializableValue(CborRaw.InlineSerializer)

/**
 * Encodes [item] at the position of this encoder, byte-exact and with its tags, e.g. a value that needs a tag that
 * kotlinx.serialization can only add to a property (`@ValueTags`).
 *
 * Works under [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only, and throws before it writes
 * anything otherwise.
 */
internal fun Encoder.encodeCborRaw(item: CborRaw) = encodeSerializableValue(CborRaw.InlineSerializer, item)

/** The CBOR text string [text], tagged with [tag]. */
internal fun taggedText(tag: ULong, text: String): CborRaw =
    CborRaw.deserialize(coseCompliantSerializer.encodeToByteArray(String.serializer(), text)).tagged(tag)

/**
 * The entries of this CBOR map by their text string keys, ignoring entries with other keys.
 *
 * @throws SerializationException if this is not a map, or a key occurs twice
 */
internal fun CborRaw.entriesByTextKey(name: String): Map<String, CborRaw> {
    if (type != CborRaw.Type.MAP) throw SerializationException("$name must be a map, but is $type")
    val entries = entries().filter { it.first.type == CborRaw.Type.TEXT_STRING }.map { it.first.text() to it.second }
    if (entries.map { it.first }.distinct().size != entries.size)
        throw SerializationException("$name must not contain a key twice")
    return entries.toMap()
}

/**
 * Decodes an element value with the serializer registered in [CborCredentialSerializer] for [namespace] and
 * [elementIdentifier], or `null` if there is none or it fails.
 */
internal fun CborRaw.decodeRegisteredElementValue(namespace: String, elementIdentifier: String?): Any? =
    elementIdentifier?.let { CborCredentialSerializer.lookupSerializer(namespace, it) }?.let { serializer ->
        catchingUnwrapped { decodeAs(serializer) }.getOrNull()
            ?: catchingUnwrapped { untagged.decodeAs(serializer) }.getOrNull()
    }

/** CBOR tag of a full-date text string, i.e. a [LocalDate] (RFC 8943, 2). */
internal const val TAG_FULL_DATE: ULong = 1004uL

/** CBOR tag of a date-time text string, i.e. an [Instant] (RFC 8949, 3.4.1). */
internal const val TAG_DATE_TIME: ULong = 0uL

/**
 * Decodes a value without a registered serializer by its CBOR type and tags, or `null` for other types:
 *  - a text string tagged as a full-date ([TAG_FULL_DATE]) as a [LocalDate], tagged as a date-time ([TAG_DATE_TIME]) as
 *    an [Instant], and else, also if the tagged text is no valid date, as a [String],
 *  - a byte string as a [ByteArray], a boolean as a [Boolean], an integer as a [Long],
 *  - a single-precision floating point number as a [Float], and a half- or double-precision one as a [Double].
 */
internal fun CborRaw.decodeByCborType(): Any? = when (type) {
    CborRaw.Type.TEXT_STRING -> text().let { text ->
        when {
            TAG_FULL_DATE in tags -> catchingUnwrapped { LocalDate.parse(text) }.getOrElse { text }
            TAG_DATE_TIME in tags -> catchingUnwrapped { Instant.parse(text) }.getOrElse { text }
            else -> text
        }
    }

    CborRaw.Type.BYTE_STRING -> bytes()
    CborRaw.Type.TRUE, CborRaw.Type.FALSE -> bool()
    CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> long()
    CborRaw.Type.FLOAT -> if (untagged.encoded.first() == SINGLE_PRECISION_FLOAT) double().toFloat() else double()
    else -> null
}

/** The initial byte of a single-precision floating point number (RFC 8949, 3.3). */
private const val SINGLE_PRECISION_FLOAT: Byte = 0xFA.toByte()
