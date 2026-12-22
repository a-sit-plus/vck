package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.CoseSign1
import kotlinx.serialization.Contextual
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC 18013-5:2021 standard: Data structure for mdoc request (8.3.2.1.2.1)
 */
@ConsistentCopyVisibility
@Serializable
data class IssuerSigned private constructor(
    @SerialName("nameSpaces")
    @Serializable(with = NamespacedIssuerSignedListSerializer::class)
    val namespaces: Map<String, @Contextual IssuerSignedList>? = null,
    @SerialName("issuerAuth")
    @Serializable(with = IssuerAuthSerializer::class)
    val issuerAuth: CoseSign1<CoseHeaderMdoc, MobileSecurityObject>,
) {

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is IssuerSigned) return false

        if (issuerAuth != other.issuerAuth) return false
        if (namespaces != other.namespaces) return false

        return true
    }

    override fun hashCode(): Int {
        var result = issuerAuth.hashCode()
        result = 31 * result + (namespaces?.hashCode() ?: 0)
        return result
    }

    companion object {
        // Note: Can't be a secondary constructor, because it would have the same JVM signature as the primary one.
        /**
         * Ensures the serialization of this structure in [Document.issuerSigned]:
         * ```
         * IssuerNameSpaces = { ; Returned data elements for each namespace
         *     + NameSpace => [ + IssuerSignedItemBytes ]
         * }
         * IssuerSignedItemBytes = #6.24(bstr .cbor IssuerSignedItem)
         * ```
         *
         * Neither may be empty, so name spaces without items are left out, and [namespaces] is `null` without any.
         *
         * See ISO/IEC 18013-5:2021, 8.3.2.1.2.2 Device retrieval mdoc response
         */
        fun fromIssuerSignedItems(
            namespacedItems: Map<String, List<IssuerSignedItem>>,
            issuerAuth: CoseSign1<CoseHeaderMdoc, MobileSecurityObject>,
        ): IssuerSigned = IssuerSigned(
            namespaces = namespacedItems.filterValues { it.isNotEmpty() }.map { (namespace, value) ->
                namespace to IssuerSignedList.fromIssuerSignedItems(value, namespace)
            }.toMap().ifEmpty { null },
            issuerAuth = issuerAuth,
        )

        /**
         * Like [fromIssuerSignedItems], but keeps the encoding of every item in [namespacedItems], e.g. to disclose
         * items of an issued credential, whose digests in the MSO are over exactly these bytes
         * (ISO/IEC 18013-5:2021, 9.1.2.5).
         */
        fun fromIssuerSignedLists(
            namespacedItems: Map<String, IssuerSignedList>,
            issuerAuth: CoseSign1<CoseHeaderMdoc, MobileSecurityObject>,
        ): IssuerSigned = IssuerSigned(
            namespaces = namespacedItems.filterValues { it.entries.isNotEmpty() }.ifEmpty { null },
            issuerAuth = issuerAuth,
        )
    }
}
