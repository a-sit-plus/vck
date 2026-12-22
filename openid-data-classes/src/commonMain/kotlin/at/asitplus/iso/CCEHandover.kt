package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.Serializable
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborArray
import kotlinx.serialization.cbor.CborTag.CBOR_ENCODED_DATA
import kotlinx.serialization.cbor.ValueTags

/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: Handover of concurrent channel engagement (11.7.1)
 *
 * ```
 * CCEHandover = [
 *     CCEHandoverSelectBytes,
 *     CCEHandoverRequestBytes
 * ]
 * CCEHandoverSelectBytes = #6.24(bstr .cbor CCEHandoverSelect)
 * CCEHandoverRequestBytes = #6.24(bstr .cbor CCEHandoverRequest)
 * ```
 *
 * The two byte strings are tagged, which distinguishes it from the [at.asitplus.dcapi.NFCHandover].
 */
@Serializable
@CborArray
data class CCEHandover(
    /** The encoded `CCEHandoverSelect` message of the mdoc, as sent, i.e. the content of `CCEHandoverSelectBytes`. */
    @ByteString
    @ValueTags(CBOR_ENCODED_DATA)
    val handoverSelect: ByteArray,
    /** The encoded `CCEHandoverRequest` message of the reader, as sent, i.e. the content of `CCEHandoverRequestBytes`. */
    @ByteString
    @ValueTags(CBOR_ENCODED_DATA)
    val handoverRequest: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is CCEHandover) return false

        if (!handoverSelect.contentEquals(other.handoverSelect)) return false
        if (!handoverRequest.contentEquals(other.handoverRequest)) return false

        return true
    }

    override fun hashCode(): Int = 31 * handoverSelect.contentHashCode() + handoverRequest.contentHashCode()

    override fun toString(): String = "CCEHandover(" +
            "handoverSelect=${handoverSelect.encodeToString(Base16Strict)}, " +
            "handoverRequest=${handoverRequest.encodeToString(Base16Strict)})"
}
