package at.asitplus.wallet.lib.data

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.io.Base64Strict
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonUnquotedLiteral

/**
 * Converts CBOR data items to JSON as
 * [RFC 8949, Section 6.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-6.1) advises, e.g. the value of an
 * ISO mdoc data element for DCQL value matching (OpenID4VP 1.0, 6.3) or to display it.
 *
 * RFC 8949, 6.1 is "non-normative advice". It leaves the substitute value to the converter, which is [JsonNull] here.
 * The rules, in the order of RFC 8949, 6.1:
 * - An integer (major types 0 and 1) becomes a number, also beyond the range of [Long], with its exact decimal.
 * - A byte string (major type 2) becomes a base64url string without padding, unless an encoding hint applies, see
 *   below.
 * - A text string (major type 3) becomes a string.
 * - An array (major type 4) becomes an array, converted item by item.
 * - A map (major type 5) becomes an object, "directly only if all keys are UTF-8 strings". Other keys would introduce
 *   "a danger of key collision", so a map with any other key, also a tagged text string, becomes the substitute.
 * - False, true and null become `false`, `true` and `null`.
 * - A floating-point number becomes a number if it is finite, else the substitute.
 * - Any other simple value, e.g. undefined, becomes the substitute.
 * - A bignum (tags 2 and 3) becomes the base64url string without padding of its byte string, with a leading `~` for
 *   tag 3.
 * - A byte string with an encoding hint (tags 21 to 23) is encoded as the hint says: base64url without padding (21),
 *   base64 with padding (22) or base16 with upper case letters (23). As RFC 8949, 3.4.5.2 says, a hint on an array or
 *   a map applies to every byte string in it that is not under another hint.
 * - For any other tag, the content is converted and the tag number is ignored. So a full-date (tag 1004) and a
 *   date-time (tag 0) become their text exactly as encoded, and an embedded data item (tag 24) becomes the base64url
 *   string of its byte string.
 * - Indefinite-length items are converted like definite-length ones.
 */
object CborToJsonConverter {

    /** Converts [item] to JSON as RFC 8949, Section 6.1 advises, with [JsonNull] as the substitute value. */
    fun toJsonElement(item: CborRaw): JsonElement = item.convert(ByteStringEncoding.BASE64URL)

    private enum class ByteStringEncoding { BASE64URL, BASE64, BASE16 }

    private fun CborRaw.convert(inheritedEncoding: ByteStringEncoding): JsonElement {
        var encoding = inheritedEncoding
        tags.forEachIndexed { index, tag ->
            val innermost = index == tags.lastIndex
            when (tag) {
                TAG_POSITIVE_BIGNUM if innermost && type == CborRaw.Type.BYTE_STRING ->
                    return JsonPrimitive(bytes().encodeToString(Base64UrlStrict))

                TAG_NEGATIVE_BIGNUM if innermost && type == CborRaw.Type.BYTE_STRING ->
                    return JsonPrimitive("~" + bytes().encodeToString(Base64UrlStrict))

                TAG_EXPECTED_BASE64URL -> encoding = ByteStringEncoding.BASE64URL
                TAG_EXPECTED_BASE64 -> encoding = ByteStringEncoding.BASE64
                TAG_EXPECTED_BASE16 -> encoding = ByteStringEncoding.BASE16
            }
        }
        return untagged.convertUntagged(encoding)
    }

    private fun CborRaw.convertUntagged(encoding: ByteStringEncoding): JsonElement = when (type) {
        CborRaw.Type.UNSIGNED_INT, CborRaw.Type.NEGATIVE_INT -> integer()
        CborRaw.Type.BYTE_STRING -> JsonPrimitive(bytes().encode(encoding))
        CborRaw.Type.TEXT_STRING -> JsonPrimitive(text())
        CborRaw.Type.ARRAY -> JsonArray(items().map { it.convert(encoding) })
        CborRaw.Type.MAP -> entries().let { entries ->
            if (entries.all { it.first.type == CborRaw.Type.TEXT_STRING && it.first.tags.isEmpty() })
                JsonObject(entries.associate { it.first.text() to it.second.convert(encoding) })
            else JsonNull
        }

        CborRaw.Type.FALSE, CborRaw.Type.TRUE -> JsonPrimitive(bool())
        CborRaw.Type.FLOAT -> double().let { if (it.isFinite()) JsonPrimitive(it) else JsonNull }
        CborRaw.Type.NULL, CborRaw.Type.UNDEFINED, CborRaw.Type.SIMPLE -> JsonNull
    }

    @OptIn(ExperimentalStdlibApi::class)
    private fun ByteArray.encode(encoding: ByteStringEncoding): String = when (encoding) {
        ByteStringEncoding.BASE64URL -> encodeToString(Base64UrlStrict)
        ByteStringEncoding.BASE64 -> encodeToString(Base64Strict)
        ByteStringEncoding.BASE16 -> toHexString(HexFormat.UpperCase)
    }

    /**
     * The number of an untagged integer, also beyond the range of [Long]: an unsigned integer up to 2^64-1 and a
     * negative one down to -2^64, whose argument is read from the head (RFC 8949, 3.1).
     */
    @OptIn(ExperimentalSerializationApi::class)
    private fun CborRaw.integer(): JsonPrimitive {
        if (fitsLong()) return JsonPrimitive(long())
        val argument = encoded.let { head ->
            (1..8).fold(0uL) { acc, i -> (acc shl 8) or head[i].toUByte().toULong() }
        }
        val decimal = if (type == CborRaw.Type.UNSIGNED_INT) argument.toString()
        // -1 - argument, where argument + 1 overflows for 2^64-1
        else "-" + if (argument == ULong.MAX_VALUE) "18446744073709551616" else (argument + 1uL).toString()
        return JsonUnquotedLiteral(decimal)
    }

    /** Only an argument of 8 bytes (additional information 27) can exceed the range of [Long]. */
    private fun CborRaw.fitsLong(): Boolean {
        val head = encoded
        if (head.first().toInt() and 0x1F != 27) return true
        return head[1].toInt() and 0x80 == 0
    }

    /** Positive bignum (RFC 8949, 3.4.3). */
    private const val TAG_POSITIVE_BIGNUM = 2uL

    /** Negative bignum (RFC 8949, 3.4.3). */
    private const val TAG_NEGATIVE_BIGNUM = 3uL

    /** Expected conversion to base64url (RFC 8949, 3.4.5.2). */
    private const val TAG_EXPECTED_BASE64URL = 21uL

    /** Expected conversion to base64 (RFC 8949, 3.4.5.2). */
    private const val TAG_EXPECTED_BASE64 = 22uL

    /** Expected conversion to base16 (RFC 8949, 3.4.5.2). */
    private const val TAG_EXPECTED_BASE16 = 23uL
}
