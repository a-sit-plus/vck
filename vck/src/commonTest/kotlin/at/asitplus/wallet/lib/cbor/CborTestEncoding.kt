package at.asitplus.wallet.lib.cbor

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import io.kotest.matchers.shouldBe
import kotlinx.serialization.encodeToByteArray

/*
 * Encodes CBOR test inputs that kotlinx.serialization does not write, e.g. maps in another key order than their
 * serializers use, or items in a non-preferred encoding.
 */

/** The head of a CBOR data item of [majorType] with [argument] (RFC 8949, 3), in its preferred (shortest) encoding. */
internal fun cborHead(majorType: Int, argument: ULong): ByteArray {
    val initialByte = majorType shl 5
    fun withArgumentBytes(additionalInfo: Int, count: Int) = byteArrayOf((initialByte or additionalInfo).toByte()) +
            ByteArray(count) { (argument shr (8 * (count - 1 - it))).toByte() }
    return when {
        argument < 24u -> byteArrayOf((initialByte or argument.toInt()).toByte())
        argument <= 0xFFu -> withArgumentBytes(24, 1)
        argument <= 0xFFFFu -> withArgumentBytes(25, 2)
        argument <= 0xFFFFFFFFu -> withArgumentBytes(26, 4)
        else -> withArgumentBytes(27, 8)
    }
}

/** [value] encoded with [coseCompliantSerializer]. */
internal inline fun <reified T> cbor(value: T): ByteArray = coseCompliantSerializer.encodeToByteArray(value)

/** A CBOR map of [entries] in this order, with keys and values given encoded. */
internal fun cborMap(vararg entries: Pair<ByteArray, ByteArray>): ByteArray =
    entries.fold(cborHead(5, entries.size.toULong())) { map, (key, value) -> map + key + value }

/** This encoded CBOR with the keys of all its maps reversed, which encodes the same value differently. */
internal fun ByteArray.withReversedKeys(): ByteArray =
    CborRaw.deserialize(this).withReversedKeys().also { it.contentEquals(this) shouldBe false }

private fun CborRaw.withReversedKeys(): ByteArray {
    val item = untagged
    val content = when (item.type) {
        CborRaw.Type.MAP -> cborMap(
            *item.entries().asReversed().map { (key, value) -> key.encoded to value.withReversedKeys() }.toTypedArray()
        )

        CborRaw.Type.ARRAY -> item.items().fold(cborHead(4, item.items().size.toULong())) { array, element ->
            array + element.withReversedKeys()
        }

        else -> item.encoded
    }
    return tags.fold(byteArrayOf()) { tagHeads, tag -> tagHeads + cborHead(6, tag) } + content
}
