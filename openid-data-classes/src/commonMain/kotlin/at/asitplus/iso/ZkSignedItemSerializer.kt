package at.asitplus.iso

import kotlinx.serialization.KSerializer

/** The serializer of [ZkSignedItem], which is generated from its annotations. */
@Deprecated(
    "ZkSignedItem is @Serializable. Removed in 12.0",
    ReplaceWith("ZkSignedItem.serializer()"),
    level = DeprecationLevel.WARNING,
)
object ZkSignedItemSerializer : KSerializer<ZkSignedItem> by ZkSignedItem.serializer() {

    /** Returns this serializer, which needs no namespace. */
    @Deprecated(
        "ZkSignedItem is @Serializable. Removed in 12.0",
        ReplaceWith("ZkSignedItem.serializer()"),
        level = DeprecationLevel.WARNING,
    )
    @Suppress("UNUSED_PARAMETER", "DEPRECATION")
    operator fun invoke(namespace: String): ZkSignedItemSerializer = this
}
