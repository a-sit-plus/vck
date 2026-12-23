package at.asitplus.iso

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Part of the ISO/IEC DIS 18013-5:2026 standard: DocRequest (10.2.3)
 *
 * Fails without any requested name space (`NameSpaces = {+ NameSpace => DataElements}`), and for an
 * [AlternativeDataElementsSet.requestedElement] of [requestInfo] that is not requested in [namespaces], as "The
 * requestedElement shall also be present in the NameSpaces structure" (10.2.4). With a
 * [DocRequestInfo.dataElementIdentifierMapping], it also fails for another name space than
 * [DocRequestInfo.MAPPED_NAMESPACE], and for a data element or an alternative one without an entry in that mapping
 * (ISO/IEC FDIS 18013-5:2026, 9.2.4.11).
 */
@Serializable
data class ItemsRequest(
    @SerialName("docType")
    val docType: String,
    @SerialName("nameSpaces")
    val namespaces: Map<String, ItemsRequestList>,
    @SerialName("requestInfo")
    val requestInfo: DocRequestInfo? = null,
) {
    init {
        require(namespaces.isNotEmpty()) {
            "An ItemsRequest for $docType requests no name space"
        }
        val notRequested = requestInfo?.alternativeDataElements.orEmpty()
            .map { it.requestedElement }
            .filterNot { reference ->
                namespaces[reference.namespace]?.entries.orEmpty()
                    .any { it.dataElementIdentifier == reference.dataElementIdentifier }
            }
        require(notRequested.isEmpty()) {
            "Alternatives are given for data elements that are not requested: $notRequested"
        }
        requestInfo?.dataElementIdentifierMapping?.let { mapping ->
            val references = namespaces.flatMap { (namespace, items) ->
                items.entries.map { ElementReference(namespace, it.dataElementIdentifier) }
            } + requestInfo.alternativeDataElements.orEmpty().flatMap { it.alternativeElementSets.flatten() }
            val notMapped = references.filter {
                it.namespace != DocRequestInfo.MAPPED_NAMESPACE || it.dataElementIdentifier !in mapping
            }
            require(notMapped.isEmpty()) {
                "Data elements are not in the dataElementIdentifierMapping: $notMapped"
            }
        }
    }
}
