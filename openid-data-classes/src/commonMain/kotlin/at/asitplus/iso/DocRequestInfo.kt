package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.io.TransformingSerializerTemplate
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.cbor.ByteString
import kotlinx.serialization.cbor.CborArray
import kotlinx.serialization.cbor.ValueTags


/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: Additional document request info (9.2.4)
 *
 * Fails for an empty [alternativeDataElements] or [issuerIdentifiers], which the CDDL of 9.2.4 does not allow
 * (`[+ AlternativeDataElementsSet]`, `[+IssuerIdentifier]`), for a [dataElementIdentifierMapping] that is empty,
 * contains an empty path, or is given for an mdoc, i.e. without another [docFormat] (ISO/IEC FDIS 18013-5:2026,
 * 9.2.4.11), and for empty [transactionData] (ibid., 9.2.9). An instance without any value is not rejected, although
 * "If present, DocRequestInfo shall contain at least one key-value pair": it is also what decoding one that contains
 * only application-specific extensions (`* tstr => Ext`) results in.
 */
@Serializable
data class DocRequestInfo(
    @SerialName("alternativeDataElements")
    val alternativeDataElements: List<AlternativeDataElementsSet>? = null,
    @SerialName("issuerIdentifiers")
    @ByteString
    val issuerIdentifiers: List<ByteArray>? = null,
    @SerialName("uniqueDocSetRequired")
    val uniqueDocSetRequired: Boolean? = null,
    @SerialName("maximumResponseSize")
    val maximumResponseSize: UInt? = null,
    @SerialName("zkRequest")
    val zkRequest: ZkRequest? = null,
    /** `EncryptionParametersBytes = #6.24(bstr .cbor EncryptionParameters)` (ISO/IEC FDIS 18013-5:2026, 9.2.4.1). */
    @SerialName("docResponseEncryption")
    @ValueTags(24U)
    val docResponseEncryption: ByteStringWrapper<DocResponseEncryptionParameters>? = null,
    /**
     * The CBOR-encoded registration certificate (WRPRC) of the relying party, which a request to an EUDI Wallet
     * contains (ETSI TS 119 472-2 V1.2.1, ISO/IEC 18013-5-REQ-05 to -07, as adapted by CIR (EU) 2026/1731,
     * Annex XII). The adaptation voids `euWrpRegistrarInfo` (REQ-08 to -11).
     */
    @SerialName("euWrprc")
    @ByteString
    val euWrprc: ByteArray? = null,
    /**
     * Whether a non-key-bound mdoc may answer the document request. "If this value is not set to True, the DocRequest
     * can only be satisfied with a key-bound credential" (ISO/IEC FDIS 18013-5:2026, 9.2.4.9).
     */
    @SerialName("nonKeyBoundSupported")
    val nonKeyBoundSupported: Boolean? = null,
    /**
     * Format of the requested document, [DOC_FORMAT_MSO_MDOC] if absent (ISO/IEC FDIS 18013-5:2026, 9.2.4.10). A
     * document of another format is returned as an [OtherDocument].
     */
    @SerialName("docFormat")
    val docFormat: String? = null,
    /**
     * Path of each requested data element identifier in a document of another [docFormat], whose data elements are
     * requested in the name space [MAPPED_NAMESPACE] (ISO/IEC FDIS 18013-5:2026, 9.2.4.11).
     */
    @SerialName("dataElementIdentifierMapping")
    val dataElementIdentifierMapping: Map<String, List<DataElementPathComponent>>? = null,
    /**
     * Input for the signature over transaction data by the transaction data type, which defines the content of its map
     * (ISO/IEC FDIS 18013-5:2026, 9.2.9). Each type is also requested as a data element of the name space
     * [TRANSACTION_DATA_NAMESPACE].
     */
    @SerialName("transactionData")
    val transactionData: Map<String, Map<String, @Serializable(with = CborRaw.InlineSerializer::class) CborRaw>>? = null,
) {
    init {
        require(alternativeDataElements == null || alternativeDataElements.isNotEmpty()) {
            "alternativeDataElements must not be empty if present"
        }
        require(issuerIdentifiers == null || issuerIdentifiers.isNotEmpty()) {
            "issuerIdentifiers must not be empty if present"
        }
        if (dataElementIdentifierMapping != null) {
            require(docFormat != null && docFormat != DOC_FORMAT_MSO_MDOC) {
                "dataElementIdentifierMapping must not be present for the docFormat $docFormat"
            }
            require(dataElementIdentifierMapping.isNotEmpty()) {
                "dataElementIdentifierMapping must not be empty if present"
            }
            require(dataElementIdentifierMapping.values.none { it.isEmpty() }) {
                "A path of dataElementIdentifierMapping is empty"
            }
        }
        require(transactionData == null || transactionData.isNotEmpty()) {
            "transactionData must not be empty if present"
        }
    }

    /**
     * Whether this has any of the elements ISO/IEC FDIS 18013-5:2026 defines, i.e. not only extensions like [euWrprc],
     * so that the version of the [DeviceRequest] "shall be "1.1"" (9.2.2).
     */
    internal val requiresVersion11: Boolean
        get() = copy(euWrprc = null) != DocRequestInfo()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other == null || this::class != other::class) return false

        other as DocRequestInfo

        if (alternativeDataElements != other.alternativeDataElements) return false
        if (!issuerIdentifiers.contentEqualsElementwise(other.issuerIdentifiers)) return false
        if (uniqueDocSetRequired != other.uniqueDocSetRequired) return false
        if (maximumResponseSize != other.maximumResponseSize) return false
        if (zkRequest != other.zkRequest) return false
        if (docResponseEncryption != other.docResponseEncryption) return false
        // arrays compare by identity with `==` on every platform, so compare their content
        if (!euWrprc.contentEquals(other.euWrprc)) return false
        if (nonKeyBoundSupported != other.nonKeyBoundSupported) return false
        if (docFormat != other.docFormat) return false
        if (dataElementIdentifierMapping != other.dataElementIdentifierMapping) return false
        if (transactionData != other.transactionData) return false

        return true
    }

    override fun hashCode(): Int {
        var result = alternativeDataElements?.hashCode() ?: 0
        result = 31 * result + (issuerIdentifiers?.fold(1) { acc, arr -> 31 * acc + arr.contentHashCode() } ?: 0)
        result = 31 * result + (uniqueDocSetRequired?.hashCode() ?: 0)
        result = 31 * result + (maximumResponseSize?.hashCode() ?: 0)
        result = 31 * result + (zkRequest?.hashCode() ?: 0)
        result = 31 * result + (docResponseEncryption?.hashCode() ?: 0)
        result = 31 * result + euWrprc.contentHashCode()
        result = 31 * result + (nonKeyBoundSupported?.hashCode() ?: 0)
        result = 31 * result + (docFormat?.hashCode() ?: 0)
        result = 31 * result + (dataElementIdentifierMapping?.hashCode() ?: 0)
        result = 31 * result + (transactionData?.hashCode() ?: 0)
        return result
    }

    companion object {
        /** The [docFormat] of an mdoc, assumed if it is absent (ISO/IEC FDIS 18013-5:2026, 9.2.4.10). */
        const val DOC_FORMAT_MSO_MDOC = "mso_mdoc"

        /** The [docFormat] of an SD-JWT VC (ISO/IEC FDIS 18013-5:2026, H.2). */
        const val DOC_FORMAT_SD_JWT = "dc+sd-jwt"

        /** The only name space with a [dataElementIdentifierMapping] (ISO/IEC FDIS 18013-5:2026, 9.2.4.11). */
        const val MAPPED_NAMESPACE = "_"

        /** The name space of requested and signed transaction data types (ISO/IEC FDIS 18013-5:2026, 9.2.9). */
        const val TRANSACTION_DATA_NAMESPACE = "org.iso.transactiondata"
    }
}

/** Compares the arrays of both lists by content, which `List.equals` does not, as it compares arrays by identity. */
internal fun List<ByteArray>?.contentEqualsElementwise(other: List<ByteArray>?): Boolean =
    if (this == null || other == null) this === other
    else size == other.size && indices.all { this[it].contentEquals(other[it]) }

/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: Additional document request info (9.2.4)
 *
 * Instead of [requestedElement], "all of the data elements of one of the AlternativeElementSet has to be returned",
 * in the order of preference of [alternativeElementSets]. Fails for an empty [alternativeElementSets] or an empty set
 * in it (`"alternativeElementSets": [+AlternativeElementSet]`, `AlternativeElementSet = [+ ElementReference]`).
 */
@Serializable
data class AlternativeDataElementsSet(
    @SerialName("requestedElement")
    val requestedElement: ElementReference,
    @SerialName("alternativeElementSets")
    val alternativeElementSets: List<List<ElementReference>>,
) {
    init {
        require(alternativeElementSets.isNotEmpty()) { "No alternative element set for $requestedElement" }
        require(alternativeElementSets.none { it.isEmpty() }) {
            "An alternative element set for $requestedElement is empty"
        }
    }
}


/**
 * Part of the ISO/IEC FDIS 18013-5:2026 standard: Additional document request info (9.2.4),
 * `ElementReference = [NameSpace, DataElementIdentifier]`
 */
@Serializable
@CborArray
data class ElementReference(
    val namespace: String,
    val dataElementIdentifier: String,
) {
    /**
     * Serializes the reference as the array `[namespace, dataElementIdentifier]` in every format, as its CDDL defines
     * it (ISO/IEC FDIS 18013-5:2026, 9.2.4), also in JSON, where its default serializer encodes an object.
     */
    object ArraySerializer : KSerializer<ElementReference> by TransformingSerializerTemplate(
        parent = ListSerializer(String.serializer()),
        encodeAs = { listOf(it.namespace, it.dataElementIdentifier) },
        decodeAs = {
            require(it.size == 2) { "An ElementReference has a name space and a data element identifier: $it" }
            ElementReference(it[0], it[1])
        },
        serialName = "at.asitplus.iso.ElementReference.Array",
    )
}
