package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ValueTags

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for mdoc request (8.3.2.1.2.1)
 */
@Serializable
data class DocRequest(
    @SerialName("itemsRequest")
    @Serializable(with = ReserializableByteStringSerializer::class)
    @ValueTags(24U)
    val itemsRequest: ByteStringWrapper<ItemsRequest>,
    @SerialName("readerAuth")
    @Serializable(with = CoseSign1BytesSerializer::class)
    val readerAuth: CoseSign1<CoseHeaderLegacy, ByteArray>? = null,
) {
    override fun toString(): String =
        "DocRequest(itemsRequest=${itemsRequest.value}, readerAuth=$readerAuth)"

}