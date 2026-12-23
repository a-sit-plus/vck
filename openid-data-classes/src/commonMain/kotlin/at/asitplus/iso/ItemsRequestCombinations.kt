package at.asitplus.iso

/**
 * Requests [common] and one of the [options], preferring earlier ones, like DCQL claim combinations
 * (OpenID4VP 1.0, 6.4.1): the first option is requested, and the other options are the alternatives of its single
 * data element (ISO/IEC FDIS 18013-5:2026, 9.2.4). Data elements that all options share are requested directly.
 * For example:
 *
 *  - `[age_over_18]`, `[age_in_years]`, `[birth_date]` requests `age_over_18` with the alternatives
 *    `[age_in_years]` and `[birth_date]`, the example of ISO/IEC FDIS 18013-5:2026, 9.2.4
 *  - `[family_name, postal_code]`, `[family_name, locality, region]` requests `family_name` and `postal_code`, the
 *    latter with the alternative `[locality, region]`
 *  - `[family_name, portrait]`, `[family_name]` requests only `family_name`
 *
 * The last case is the one ISO can not express exactly: an option that every other option contains, such as the
 * fallback of claims requested if available. ISO has no optional data elements, so only that option is requested,
 * which the verifier accepts, although it prefers more.
 *
 * Every response that satisfies the request is one of the options, as it returns the data element of the first
 * option or all of another option. Alternative data elements are retained like the one they replace, as "The
 * IntentToRetain value of the requestedElement also applies to the alternative data elements" (ibid.), so
 * [intentToRetain] retaining them differently fails. Data elements of [intentToRetain] that are not requested are
 * ignored. The alternatives are added to [requestInfo], which must not have any of its own. If it has no value even
 * so, it is left out, as "If present, DocRequestInfo shall contain at least one key-value pair" (ibid., 9.2.4.1).
 *
 * Fails without [options]; if nothing is requested, as an `ItemsRequest` requests at least one data element
 * (`NameSpaces = {+ NameSpace => DataElements}`, ISO/IEC FDIS 18013-5:2026, 9.2.3); and if the first option has
 * several data elements apart from the shared ones while another option has any, e.g. `[given_name, family_name]`,
 * `[full_name]`: ISO replaces each requested data element on its own, "for each data element in NameSpaces" (ibid.,
 * 9.2.8 step a) 5), so a response could keep `given_name` and replace only `family_name` with `full_name`, which is
 * none of the options, while DCQL "requests one combination of the claims" (OpenID4VP 1.0, 6.4.1).
 */
fun ItemsRequest.Companion.ofCombinations(
    docType: String,
    common: Set<ElementReference>,
    options: List<Set<ElementReference>>,
    intentToRetain: Set<ElementReference> = setOf(),
    requestInfo: DocRequestInfo? = null,
): ItemsRequest {
    require(options.isNotEmpty()) {
        "At least one option of data elements is required"
    }
    require(requestInfo?.alternativeDataElements == null) {
        "The request info has alternative data elements already"
    }
    val shared = common + options.reduce { first, second -> first intersect second }
    val remaining = options.map { it - shared }.distinct()
    val firstOption = if (remaining.any { it.isEmpty() }) setOf() else remaining.first()
    val otherOptions = remaining.drop(1)
    require(firstOption.size <= 1 || otherOptions.isEmpty()) {
        "The first option has the data elements $firstOption apart from the ones all options share, " +
                "but ISO replaces each of them with an alternative on its own, so a response could combine options"
    }
    val dataElements = shared + firstOption
    require(dataElements.isNotEmpty()) {
        "An ItemsRequest should request at least one data element, but none is requested here"
    }
    val alternatives = firstOption.map { element ->
        AlternativeDataElementsSet(
            requestedElement = element,
            alternativeElementSets = otherOptions.map { it.toList() },
        )
    }
    alternatives.forEach { set ->
        val retained = set.requestedElement in intentToRetain
        val differently = set.alternativeElementSets.flatten().filter { (it in intentToRetain) != retained }
        require(differently.isEmpty()) {
            "The alternatives $differently are to be retained differently than ${set.requestedElement}"
        }
    }
    val namespaces = dataElements
        .groupBy(
            keySelector = { it.namespace },
            valueTransform = { SingleItemsRequest(it.dataElementIdentifier, it in intentToRetain) },
        )
        .mapValues { ItemsRequestList(it.value) }
    val info = (requestInfo ?: DocRequestInfo()).copy(alternativeDataElements = alternatives.ifEmpty { null })
    return ItemsRequest(
        docType = docType,
        namespaces = namespaces,
        requestInfo = info.takeUnless { it == DocRequestInfo() },
    )
}
