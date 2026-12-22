package at.asitplus.iso

import kotlinx.serialization.KSerializer

/** The serializer of [IssuerSignedItem], which is generated from its annotations. */
@Deprecated(
    "IssuerSignedItem is @Serializable. Removed in 12.0",
    ReplaceWith("IssuerSignedItem.serializer()"),
    level = DeprecationLevel.WARNING,
)
object IssuerSignedItemSerializer : KSerializer<IssuerSignedItem> by IssuerSignedItem.serializer() {

    /** Returns this serializer, which needs neither a namespace nor an element identifier. */
    @Deprecated(
        "IssuerSignedItem is @Serializable. Removed in 12.0",
        ReplaceWith("IssuerSignedItem.serializer()"),
        level = DeprecationLevel.WARNING,
    )
    @Suppress("UNUSED_PARAMETER", "DEPRECATION")
    operator fun invoke(namespace: String, elementIdentifier: String): IssuerSignedItemSerializer = this
}
