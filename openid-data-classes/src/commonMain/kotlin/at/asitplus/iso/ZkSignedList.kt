package at.asitplus.iso

import kotlinx.serialization.Serializable

/** The data elements of one namespace of a ZKP mdoc response (ISO/IEC DIS 18013-5:2026, 10.3.4). */
@Serializable(with = ZkSignedListSerializer::class)
data class ZkSignedList(
    val entries: List<ZkSignedItem>,
)
