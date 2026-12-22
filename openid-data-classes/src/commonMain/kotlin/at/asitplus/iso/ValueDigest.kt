package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import io.matthewnelson.encoding.base16.Base16
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString

/**
 * Convenience class with a custom serializer ([ValueDigestListSerializer]) to prevent
 * usage of the type `Map<String, Map<UInt, ByteArray>>` in [MobileSecurityObject.valueDigests].
 */
data class ValueDigest(
    val key: UInt,
    val value: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as ValueDigest

        if (key != other.key) return false
        return value.contentEquals(other.value)
    }

    override fun hashCode(): Int {
        var result = key.hashCode()
        result = 31 * result + value.contentHashCode()
        return result
    }

    override fun toString(): String =
        "ValueDigest(key=$key, value=${value.encodeToString(Base16(strict = true))})"

    companion object {
        /**
         * Input for digest calculation is this structure:
         * `IssuerSignedItemBytes = #6.24(bstr .cbor IssuerSignedItem)`
         *
         * See ISO/IEC 18013-5:2021, 9.1.2.5 Message digest function
         */
        suspend fun fromIssuerSignedItem(
            value: IssuerSignedItem,
            digest: Digest = Digest.SHA256,
        ): ValueDigest = ValueDigest(
            key = value.digestId,
            value = digest.digest(CborRaw.deserialize(value.serialize()).embedded().encoded)
        )

        /** Like [fromIssuerSignedItem], which needs no namespace. */
        @Deprecated(
            "The namespace is not needed",
            ReplaceWith("fromIssuerSignedItem(value, digest)"),
            level = DeprecationLevel.WARNING,
        )
        @Suppress("UNUSED_PARAMETER")
        suspend fun fromIssuerSignedItem(
            value: IssuerSignedItem,
            namespace: String,
            digest: Digest = Digest.SHA256,
        ): ValueDigest = fromIssuerSignedItem(value, digest)

        private fun IssuerSignedItem.serialize(): ByteArray =
            coseCompliantSerializer.encodeToByteArray(IssuerSignedItem.serializer(), this)
    }
}
