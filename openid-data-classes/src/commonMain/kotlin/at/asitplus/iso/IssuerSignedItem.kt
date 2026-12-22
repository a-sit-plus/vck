package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for mdoc request (8.3.2.1.2.1)
 *
 * Equal items have equal fields, the [elementValue] compared by its encoding ([CborRaw.equals]): the same value in
 * another encoding makes other `IssuerSignedItemBytes`, and so another digest.
 *
 * Serializes with [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only, which keeps the
 * [elementValue] byte for byte, and accepts the entries in any order. To keep the bytes of a received item, e.g. for its
 * digest, decode it within an [IssuerSignedList].
 */
@Serializable
data class IssuerSignedItem(
    @SerialName(PROP_DIGEST_ID)
    @Serializable(with = DigestIdSerializer::class)
    val digestId: UInt,
    @SerialName(PROP_RANDOM)
    @ByteString
    val random: ByteArray,
    @SerialName(PROP_ELEMENT_ID)
    override val elementIdentifier: String,
    /** The data element value as encoded, see [Item.elementValue]. */
    @SerialName(PROP_ELEMENT_VALUE)
    @Serializable(with = CborRaw.InlineSerializer::class)
    override val elementValue: CborRaw,
) : Item {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as IssuerSignedItem

        if (digestId != other.digestId) return false
        if (!random.contentEquals(other.random)) return false
        if (elementIdentifier != other.elementIdentifier) return false
        if (elementValue != other.elementValue) return false

        return true
    }

    override fun hashCode(): Int {
        var result = digestId.hashCode()
        result = 31 * result + random.contentHashCode()
        result = 31 * result + elementIdentifier.hashCode()
        result = 31 * result + elementValue.hashCode()
        return result
    }

    /** With the [elementValue] in diagnostic notation. Values are personal data: keep them out of logs. */
    override fun toString(): String = "IssuerSignedItem(digestId=$digestId," +
            " random=${random.encodeToString(Base16Strict)}," +
            " elementIdentifier='$elementIdentifier'," +
            " elementValue=$elementValue)"

    companion object {
        internal const val PROP_DIGEST_ID = "digestID"
        internal const val PROP_RANDOM = "random"
        internal const val PROP_ELEMENT_ID = "elementIdentifier"
        internal const val PROP_ELEMENT_VALUE = "elementValue"
    }
}
