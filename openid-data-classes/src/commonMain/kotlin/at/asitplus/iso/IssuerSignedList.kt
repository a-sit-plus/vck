package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import kotlinx.serialization.Serializable

/**
 * Convenience class with a custom serializer ([IssuerSignedListSerializer]) to prevent
 * usage of the type `Map<String, List<ByteStringWrapper<IssuerSignedItem>>>` in [IssuerSigned.namespaces].
 */
@Serializable(with = IssuerSignedListSerializer::class)
data class IssuerSignedList(
    val entries: List<ByteStringWrapper<IssuerSignedItem>>,
) {
    override fun toString(): String = "IssuerSignedList(entries=${entries.map { it.value }})"

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as IssuerSignedList

        return entries == other.entries
    }

    override fun hashCode(): Int = 31 * entries.hashCode()

    companion object {
        /**
         * Ensures the serialization of this structure in [Document.issuerSigned]:
         * ```
         * IssuerNameSpaces = { ; Returned data elements for each namespace
         *     + NameSpace => [ + IssuerSignedItemBytes ]
         * }
         * IssuerSignedItemBytes = #6.24(bstr .cbor IssuerSignedItem)
         * ```
         *
         * See ISO/IEC 18013-5:2021, 8.3.2.1.2.2 Device retrieval mdoc response
         *
         * Every item carries its encoding, the `IssuerSignedItem` within `IssuerSignedItemBytes`, as
         * [ByteStringWrapper.serialized], like a decoded item, see [IssuerSignedListSerializer].
         */
        fun fromIssuerSignedItems(items: List<IssuerSignedItem>) =
            IssuerSignedList(items.map { item -> ByteStringWrapper(item, item.serialize()) })

        /** Like [fromIssuerSignedItems], which needs no namespace. */
        @Deprecated(
            "The namespace is not needed",
            ReplaceWith("fromIssuerSignedItems(items)"),
            level = DeprecationLevel.WARNING,
        )
        @Suppress("UNUSED_PARAMETER")
        fun fromIssuerSignedItems(items: List<IssuerSignedItem>, namespace: String) = fromIssuerSignedItems(items)

        private fun IssuerSignedItem.serialize(): ByteArray =
            coseCompliantSerializer.encodeToByteArray(IssuerSignedItem.serializer(), this)
    }
}
