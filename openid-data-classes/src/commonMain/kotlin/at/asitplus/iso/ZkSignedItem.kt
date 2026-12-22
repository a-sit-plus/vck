package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * A data element of a ZKP mdoc response (ISO/IEC DIS 18013-5:2026, 10.3.4). Equal items have equal fields, the
 * [elementValue] compared by its encoding ([CborRaw.equals]).
 *
 * Serializes with [at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer] only, which keeps the
 * [elementValue] byte for byte, and accepts the entries in any order.
 */
@Serializable
data class ZkSignedItem(
    @SerialName(PROP_ELEMENT_ID)
    override val elementIdentifier: String,

    /** The data element value as encoded, see [Item.elementValue]. */
    @SerialName(PROP_ELEMENT_VALUE)
    @Serializable(with = CborRaw.InlineSerializer::class)
    override val elementValue: CborRaw,
) : Item {

    companion object {
        internal const val PROP_ELEMENT_ID = "elementIdentifier"
        internal const val PROP_ELEMENT_VALUE = "elementValue"
    }
}
