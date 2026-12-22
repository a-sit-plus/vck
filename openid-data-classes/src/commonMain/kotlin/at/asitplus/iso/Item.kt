package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.SerializationException

/** An ISO mdoc data element: its identifier and its value. */
interface Item {
    val elementIdentifier: String

    /**
     * The data element value as encoded, byte for byte and with its tags: `DataElementValue = any`
     * (ISO/IEC DIS 18013-5:2026, 10.3.3). Decode it with [decodeElementValue], read a simple value with
     * [CborRaw.text], [CborRaw.long], [CborRaw.bool] or [CborRaw.bytes], or convert it to JSON with
     * `CborToJsonConverter` (vck). Build one with [ElementValue].
     */
    val elementValue: CborRaw
}

/**
 * Decodes the [Item.elementValue], tags included, with [deserializer], e.g. `item.decodeElementValue(FullDateSerializer)`
 * or, for a scheme, its serializer from `EuPidItemValueSerializerMap` (vck).
 *
 * Decodes with [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer], which verifies the tags that the
 * serializer declares (`@ValueTags`), and [FullDateSerializer] and [DateTimeSerializer] require their tag. Other
 * serializers ignore tags they do not declare, e.g. `String.serializer()` decodes `32("https://example.com")`.
 *
 * @throws SerializationException if the value does not decode with [deserializer], e.g. a full-date without tag 1004
 */
@Throws(SerializationException::class)
fun <T> Item.decodeElementValue(deserializer: DeserializationStrategy<T>): T = elementValue.decodeAs(deserializer)

/** Like [decodeElementValue], but `null` if the value does not decode, e.g. for display. */
fun <T> Item.decodeElementValueOrNull(deserializer: DeserializationStrategy<T>): T? =
    catchingUnwrapped { decodeElementValue(deserializer) }.getOrNull()
