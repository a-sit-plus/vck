package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encoding.Decoder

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

/**
 * Decodes an element value of a type that keeps its CBOR type, i.e. a text string, a boolean, an integer or a floating
 * point number, ignoring tags; `null` for other types.
 */
internal fun CborRaw.decodePrimitiveElementValue(): Any? = when (type) {
    CborRaw.Type.TEXT_STRING -> text()
    CborRaw.Type.TRUE, CborRaw.Type.FALSE -> bool()
    CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> long()
    CborRaw.Type.FLOAT -> double()
    else -> null
}
