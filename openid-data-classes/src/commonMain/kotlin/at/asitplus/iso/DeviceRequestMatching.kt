package at.asitplus.iso

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.catchingUnwrapped

/*
 * The rules of a DeviceRequest (ISO/IEC FDIS 18013-5:2026, 9.2) over the credentials of a holder and the documents of
 * a response, the counterpart of the rules of a DCQL query in at.asitplus.openid.dcql.
 */

/** The identifiers of the document requests of this request, in their order, see [DocRequestId]. */
val DeviceRequest.docRequestIds: List<DocRequestId>
    get() = docRequests.indices.map { DocRequestId(it) }

/** The [ItemsRequest] of the document request [id] of this request. Fails if this request has none at [id]. */
fun DeviceRequest.itemsRequest(id: DocRequestId): ItemsRequest =
    requireNotNull(docRequests.getOrNull(id.index)) { "There is no document request $id" }.itemsRequest.value

/**
 * The use cases of this request (ISO/IEC FDIS 18013-5:2026, 9.2.5), or, if it has none, one mandatory use case
 * with one document set of all its document requests, as a request without use cases requires each of them.
 */
val DeviceRequest.requestedUseCases: List<UseCase>
    get() = deviceRequestInfo?.value?.useCases
        ?: listOf(UseCase(mandatory = true, documentSets = listOf(docRequests.indices.map { it.toUInt() })))

/**
 * How each of [credentials] answers each document request of this request, see [ItemsRequest.match], like
 * [at.asitplus.openid.dcql.DCQLQuery.findCredentialQueryMatches]: for each document request one result per credential,
 * in the order of [credentials], failures included.
 */
fun DeviceRequest.findDocRequestMatches(
    credentials: List<IsoMdocCredential>,
): DeviceRequestMatchingResult = DeviceRequestMatchingResult(
    docRequestMatchingResults = docRequestIds.associateWith { id ->
        val itemsRequest = itemsRequest(id)
        credentials.map { itemsRequest.match(it) }
    }
)

/**
 * The data elements of [credential] to disclose for this request (ISO/IEC FDIS 18013-5:2026, 9.2.8 step a)):
 *  - for each requested data element, the element itself or one of its alternative element sets
 *    (`alternativeDataElements`) whose data elements the credential all has (ibid., 9.2.8 step a) 5)), preferring the
 *    element itself, then its alternative element sets in their order, as "The order of the elements in
 *    AlternativeElementSets indicates the order of preference" (ibid., 9.2.4); alternatives are not the End-User's
 *    choice, like DCQL claim combinations (OpenID4VP 1.0, 6.4.1)
 *  - of these choices, the most preferred whose data elements do not contain all those of another, smaller choice,
 *    as these satisfy the request as well: e.g. for `given_name` and `family_name`, each with the alternative
 *    `full_name`, and a credential lacking `family_name`, only `full_name`, not `given_name` with it. ISO replaces
 *    each requested data element on its own, so a request may allow such a combination, which discloses more than
 *    needed. A request with more than 1024 combinations of choices, e.g. one built to exhaust the holder, gets the
 *    most preferred choice of each requested data element instead
 *  - each data element once, also if it replaces several requested ones, as "that data element is still only
 *    returned once in the response structure" (ISO/IEC FDIS 18013-5:2026, 9.2.4)
 *
 * Fails if the request is for another format than an mdoc, if it is for a document encrypted for another recipient
 * (`docResponseEncryption`), which VC-K does not support yet, if the credential is not of the requested docType, if it
 * is not issued by an authority of the requested `issuerIdentifiers`, or not key-bound without `nonKeyBoundSupported`,
 * see [isAnsweredBy], and if a requested data element is missing without an available alternative. `intentToRetain`
 * controls verifier retention and does not make an element optional.
 */
fun ItemsRequest.match(credential: IsoMdocCredential): KmmResult<DocRequestMatch> = catching {
    requireMdocFormat()
    requireNoResponseEncryption()
    requireDocType(credential)
    requireIssuedByRequestedAuthority(credential)
    requireSupportedKeyBinding(credential)
    val available = credential.issuerSignedItems
    DocRequestMatch(
        disclosedItems = disclosureFrom(available.keys).associateWith { available.getValue(it) }
    )
}

/**
 * Fails unless [submitted], the submitted document requests, satisfy the [requestedUseCases] of this request, like
 * [at.asitplus.openid.dcql.DCQLQuery.checkCredentialSetQueryRequirements]. A use case is satisfied if exactly one of its
 * document sets has only submitted document requests, as "Exactly one DocumentSet has to be satisfied to satisfy the
 * documentSets" (ISO/IEC FDIS 18013-5:2026, 9.2.5), and submitting all document requests of several of its document
 * sets fails. The mdoc "has to satisfy at least one UseCase" and "each UseCase where the mandatory element in the
 * UseCase structure is set to True" (ibid.), and each submitted document request has to be one of this request, in the
 * satisfied document set of a use case.
 */
fun DeviceRequest.checkUseCaseRequirements(submitted: Set<DocRequestId>): KmmResult<Unit> = catching {
    val unknown = submitted - docRequestIds.toSet()
    require(unknown.isEmpty()) { "There are no document requests $unknown" }
    submitted.mustSatisfy(requestedUseCases)
}

/**
 * Fails unless disclosing [disclosed] of [credential] answers this request exactly, as the holder's submission has to:
 * the request is for an mdoc and has no `docResponseEncryption`, see [match], the credential is of the requested
 * docType, issued by an authority of the requested `issuerIdentifiers`, key-bound unless `nonKeyBoundSupported`, see
 * [isAnsweredBy], and has the data elements [disclosed], which are the union of one choice per requested data element,
 * the element itself or all data elements of one of its alternative element sets (ISO/IEC FDIS 18013-5:2026, 9.2.4,
 * 9.2.8 step a) 5)), so that they satisfy the request and disclose nothing else, e.g. not a requested data element
 * together with a part of its alternative element set.
 *
 * So a holder may disclose a later alternative than [match] selects.
 */
fun ItemsRequest.checkDisclosure(
    credential: IsoMdocCredential,
    disclosed: Set<ElementReference>,
): KmmResult<Unit> = catching {
    requireMdocFormat()
    requireNoResponseEncryption()
    requireDocType(credential)
    requireIssuedByRequestedAuthority(credential)
    requireSupportedKeyBinding(credential)
    val missing = disclosed - credential.issuerSignedItems.keys
    require(missing.isEmpty()) { "Credential does not contain the disclosed data elements $missing" }
    require(isAnsweredExactlyBy(disclosed)) {
        "The disclosed data elements $disclosed are not one choice of each requested data element or one of its " +
                "alternative element sets of the document request for $docType"
    }
}

/**
 * Whether [credential], e.g. a document of a response, answers this request, as a verifier checks it: the request is
 * for an mdoc, not for another [DocRequestInfo.docFormat] (ISO/IEC FDIS 18013-5:2026, 9.2.4.10), and the credential is
 * of the requested docType, matches its `issuerIdentifiers`, is key-bound unless `nonKeyBoundSupported`
 * (ibid., 9.2.4.9), and has, issuer-signed, each requested data element or all data elements of one of its alternative
 * element sets (ibid., 9.2.8 step a) 5)). Unlike [checkDisclosure], further data elements do not matter.
 *
 * The `issuerIdentifiers` are satisfied if one of them is an authority key identifier of [credential], see
 * [IsoMdocCredential.authorityKeyIdentifiers], as "An mdoc only satisfies the DocRequest if one of the
 * IssuerIdentifier matches" (ibid., 9.2.4). This is no evidence of the issuer: the `x5chain` of an `IssuerAuth` is in
 * its unprotected header (ibid., 11.3.4), which the issuer's signature does not cover, so a presenter can add
 * certificates to it. Only the validation of the credential establishes trust in its issuer.
 */
fun ItemsRequest.isAnsweredBy(credential: IsoMdocCredential): Boolean =
    isForMdoc() &&
            credential.docType == docType &&
            isIssuedByRequestedAuthority(credential) &&
            supportsKeyBindingOf(credential) &&
            isSatisfiedBy(credential.issuerSignedItems.keys)

/**
 * Fails unless [documents], e.g. the accepted ones of a response, satisfy this request, as a verifier checks it:
 * some document requests satisfy its use cases (a request without use cases requires every document request), as the
 * wallet has to submit them, see [checkUseCaseRequirements], and each of them is answered by its own document, see
 * [ItemsRequest.isAnsweredBy] (ISO/IEC FDIS 18013-5:2026, 9.2.4, 9.2.8 step a)), or by several ones if its
 * [DocRequestInfo.uniqueDocSetRequired] is `false`, e.g. for multiple diplomas (ibid., 9.2.4).
 *
 * Every document has to answer one of these document requests, as the mdoc is recommended to return "for each mandatory
 * UseCase exactly one DocumentSet", and "not return any documents and data elements not required to satisfy the
 * request" (ibid., 9.2.8). So documents that satisfy several document sets of one use case fail, e.g. a PID and an mDL
 * for a use case that accepts either, as do a second document for a document request that does not allow several, and a
 * document that answers no document request. Documents are assigned regardless of their order, each to one document
 * request, so two requests of one docType need two documents.
 *
 * A document with [IsoMdocCredential.docRequestIds] is assigned only to the document requests it names, and may answer
 * several of them, as it "identifies each DocRequest in the docRequests array that it satisfies" (ibid., 9.3.3). It
 * fails for one it names that does not exist, or that it does not answer. A document without them is accepted also in a
 * response of version 1.1, where they are mandatory, as its assignment is checked the same.
 *
 * The search tries each choice of at most one document set per use case, at most the product of the number of
 * document sets plus one over the use cases, of which a `DeviceRequest` has few. For each it assigns the documents to
 * the document requests in polynomial time, as the wallet chooses how many documents it returns.
 */
fun DeviceRequest.checkAcceptedDocuments(documents: List<IsoMdocCredential>): KmmResult<Unit> = catching {
    val useCases = requestedUseCases
    val answering = docRequestIds.associateWith { id ->
        val itemsRequest = itemsRequest(id)
        documents.indices.filter { documents[it].mayAnswer(id) && itemsRequest.isAnsweredBy(documents[it]) }
    }
    documents.forEachIndexed { index, document ->
        val unanswered = document.docRequestIds.orEmpty().filter { index !in answering[it].orEmpty() }
        require(unanswered.isEmpty()) {
            "The document at $index names the document requests $unanswered, which it does not answer"
        }
    }
    val answeringOne = documents.indices.filter { documents[it].docRequestIds == null }.toSet()
    val satisfied = useCases.choices().any { submitted ->
        catchingUnwrapped { submitted.mustSatisfy(useCases) }.isSuccess &&
                isAnsweredByAll(documents.indices, answeringOne, answering.filterKeys { it in submitted })
    }
    require(satisfied) {
        "The ${documents.size} documents do not answer document requests that satisfy the use cases of " +
                "${describe()}, one document each unless uniqueDocSetRequired is false"
    }
}

/** Whether this document names the document request [id], or none at all, see [IsoMdocCredential.docRequestIds]. */
private fun IsoMdocCredential.mayAnswer(id: DocRequestId) = docRequestIds?.contains(id) ?: true

/** See [checkUseCaseRequirements]. */
private fun Set<DocRequestId>.mustSatisfy(useCases: List<UseCase>) {
    val satisfiedSets = useCases.map { useCase ->
        useCase.docRequestIdSets().filter { containsAll(it) }
    }
    val ambiguous = satisfiedSets.indices.filter { satisfiedSets[it].size > 1 }
    require(ambiguous.isEmpty()) {
        "Several document sets of the use cases at $ambiguous are satisfied, but exactly one has to be"
    }
    useCases.forEachIndexed { index, useCase ->
        require(!useCase.mandatory || satisfiedSets[index].isNotEmpty()) {
            "The mandatory use case at index $index is not satisfied"
        }
    }
    require(satisfiedSets.any { it.isNotEmpty() }) { "No use case is satisfied" }
    val unreferenced = this - satisfiedSets.flatten().flatten().toSet()
    require(unreferenced.isEmpty()) {
        "The document requests $unreferenced are in no satisfied document set of a use case"
    }
}

/**
 * The document sets of this use case, by the identifiers of their document requests, which are positions in
 * [DeviceRequest.docRequests], as [DeviceRequest] rejects use cases that reference other positions.
 */
private fun UseCase.docRequestIdSets(): List<List<DocRequestId>> =
    documentSets.map { set -> set.map { DocRequestId(it.toInt()) } }

/** The document requests of each choice of at most one document set per use case, except the empty choice. */
private fun List<UseCase>.choices(): Sequence<Set<DocRequestId>> =
    fold(sequenceOf(setOf<DocRequestId>())) { choices, useCase ->
        choices.flatMap { chosen ->
            sequenceOf(chosen) + useCase.docRequestIdSets().asSequence().map { set -> chosen + set }
        }
    }.filter { it.isNotEmpty() }

/**
 * Whether [documents] can be assigned to the submitted document requests, the keys of [answering], which has the
 * documents that answer each: every document of [answeringOne] to one of them, every other document, which names the
 * document requests it answers, to at least one, and to each of them one document, or at least one if its
 * [DocRequestInfo.uniqueDocSetRequired] is `false`.
 *
 * So each document request that only documents of [answeringOne] answer needs its own document, and each document that
 * answers no document request accepting several needs its own document request. If both assignments exist on their own,
 * one exists that is both, as in any bipartite graph (Mendelsohn-Dulmage theorem). Every document it leaves out answers
 * a document request accepting several, and every document request it leaves out is answered by a document that may
 * answer several.
 */
private fun DeviceRequest.isAnsweredByAll(
    documents: Iterable<Int>,
    answeringOne: Set<Int>,
    answering: Map<DocRequestId, List<Int>>,
): Boolean {
    val answeringRepeatable = answering
        .filterKeys { itemsRequest(it).requestInfo?.uniqueDocSetRequired == false }
        .values.flatten().toSet()
    val answeredByOthers = (documents - answeringRepeatable).associateWith { document ->
        answering.filterValues { document in it }.keys
    }
    return answering.filterValues { answeringOne.containsAll(it) }.hasDistinctAssignment() &&
            answeredByOthers.hasDistinctAssignment()
}

/** Whether every key can be assigned one of its values that is assigned to no other key, by augmenting paths. */
private fun <K : Any, V> Map<K, Collection<V>>.hasDistinctAssignment(): Boolean {
    val assigned = mutableMapOf<V, K>()
    fun assign(key: K, visited: MutableSet<V>): Boolean = getValue(key).any { value ->
        val isFree = visited.add(value) && (assigned[value]?.let { assign(it, visited) } ?: true)
        if (isFree) assigned[value] = key
        isFree
    }
    return keys.all { assign(it, mutableSetOf()) }
}

private fun DeviceRequest.describe(): String = docRequests.joinToString { it.itemsRequest.value.describe() }

private fun ItemsRequest.describe() =
    "$docType ${namespaces.mapValues { (_, requested) -> requested.entries.map { it.dataElementIdentifier } }}"

/** See [isAnsweredBy]. */
private fun ItemsRequest.isForMdoc(): Boolean =
    (requestInfo?.docFormat ?: DocRequestInfo.DOC_FORMAT_MSO_MDOC) == DocRequestInfo.DOC_FORMAT_MSO_MDOC

private fun ItemsRequest.requireMdocFormat() {
    require(isForMdoc()) { "An mdoc does not answer a document request for the format ${requestInfo?.docFormat}" }
}

/**
 * The mdoc may ignore the requested encryption, which is only recommended, and only if it supports the mechanism
 * (ISO/IEC FDIS 18013-5:2026, 11.6.4). But then the mdoc reader would see a document meant for another recipient.
 */
private fun ItemsRequest.requireNoResponseEncryption() {
    require(requestInfo?.docResponseEncryption == null) {
        "The document request for $docType requires encrypting the document for its recipient, which is not supported"
    }
}

private fun ItemsRequest.requireDocType(credential: IsoMdocCredential) {
    require(credential.docType == docType) {
        "Credential docType ${credential.docType} does not match the requested docType $docType"
    }
}

/** See [isAnsweredBy]. */
private fun ItemsRequest.isIssuedByRequestedAuthority(credential: IsoMdocCredential): Boolean {
    val issuerIdentifiers = requestInfo?.issuerIdentifiers ?: return true
    return issuerIdentifiers.any { identifier ->
        credential.authorityKeyIdentifiers.any { it.contentEquals(identifier) }
    }
}

private fun ItemsRequest.requireIssuedByRequestedAuthority(credential: IsoMdocCredential) {
    require(isIssuedByRequestedAuthority(credential)) {
        "Credential is not issued by an authority of the requested issuer identifiers"
    }
}

/** See [isAnsweredBy]. */
private fun ItemsRequest.supportsKeyBindingOf(credential: IsoMdocCredential): Boolean =
    credential.isKeyBound || requestInfo?.nonKeyBoundSupported == true

private fun ItemsRequest.requireSupportedKeyBinding(credential: IsoMdocCredential) {
    require(supportsKeyBindingOf(credential)) {
        "Credential is not bound to a device key, which the document request for $docType does not support"
    }
}

/** The data elements of the `NameSpaces` of this request, in their order. */
private fun ItemsRequest.requestedElements(): List<ElementReference> =
    namespaces.flatMap { (namespace, requested) ->
        requested.entries.map { ElementReference(namespace, it.dataElementIdentifier) }
    }

/** The alternative element sets of this requested data element in [alternatives], in their order. */
private fun ElementReference.alternativeSets(
    alternatives: List<AlternativeDataElementsSet>,
): List<List<ElementReference>> = alternatives.filter { it.requestedElement == this }
    .flatMap { it.alternativeElementSets }

/**
 * Whether the data elements [available] satisfy this request: for each requested data element, the element itself,
 * or all data elements of one of its alternative element sets (ISO/IEC FDIS 18013-5:2026, 9.2.8 step a) 5)).
 */
private fun ItemsRequest.isSatisfiedBy(available: Set<ElementReference>): Boolean {
    val alternatives = requestInfo?.alternativeDataElements.orEmpty()
    return requestedElements().all { element ->
        element in available || element.alternativeSets(alternatives).any { available.containsAll(it) }
    }
}

/**
 * The data elements of [available] to disclose for this request, see [match]: of the combinations of one choice per
 * requested data element, in the order of preference, the first that does not contain all data elements of another.
 */
private fun ItemsRequest.disclosureFrom(available: Set<ElementReference>): Set<ElementReference> {
    val alternatives = requestInfo?.alternativeDataElements.orEmpty()
    val choices = requestedElements().map { it.choicesFrom(available, alternatives) }
    val combinations = choices.fold(1L) { product, elementChoices ->
        minOf(product * elementChoices.size, MAX_DISCLOSURE_COMBINATIONS + 1)
    }
    if (combinations > MAX_DISCLOSURE_COMBINATIONS)
        return choices.flatMapTo(linkedSetOf<ElementReference>()) { it.first() }
    val disclosures = choices.disclosures().distinct().toList()
    return disclosures.first { disclosure ->
        disclosures.none { it.size < disclosure.size && disclosure.containsAll(it) }
    }
}

/** See [match]. */
private const val MAX_DISCLOSURE_COMBINATIONS = 1024L

/**
 * The choices for this requested data element of [available] ones, in the order of preference: the element itself,
 * then each of its alternative element sets in [alternatives]. Fails if there is none.
 */
private fun ElementReference.choicesFrom(
    available: Set<ElementReference>,
    alternatives: List<AlternativeDataElementsSet>,
): List<List<ElementReference>> = (listOf(listOf(this)) + alternativeSets(alternatives))
    .filter { available.containsAll(it) }
    .ifEmpty {
        throw IllegalArgumentException(
            "Credential does not contain requested data element $['$namespace']['$dataElementIdentifier'], " +
                    "nor an alternative"
        )
    }

/**
 * The data elements of each combination of one choice of each entry, in the order of preference: the first entry's
 * choice varies slowest, and data elements are in the order of the entries.
 */
private fun List<List<List<ElementReference>>>.disclosures(): Sequence<Set<ElementReference>> =
    fold(sequenceOf<Set<ElementReference>>(setOf())) { disclosures, choices ->
        disclosures.flatMap { disclosed -> choices.asSequence().map { disclosed + it } }
    }

/** See [checkDisclosure]. */
private fun ItemsRequest.isAnsweredExactlyBy(disclosed: Set<ElementReference>): Boolean {
    val alternatives = requestInfo?.alternativeDataElements.orEmpty()
    val choices = requestedElements().map { element ->
        (listOf(listOf(element)) + element.alternativeSets(alternatives)).filter { disclosed.containsAll(it) }
    }
    if (choices.any { it.isEmpty() }) return false
    val forced = choices.filter { it.size == 1 }.flatMap { it.single() }.toSet()
    return choices.filter { it.size > 1 }.coverExactly(disclosed, forced)
}

/** Whether one choice of each entry, added to [covered], is exactly [target]; every choice is part of [target]. */
private fun List<List<List<ElementReference>>>.coverExactly(
    target: Set<ElementReference>,
    covered: Set<ElementReference>,
): Boolean = if (isEmpty()) covered == target
else first().any { choice -> drop(1).coverExactly(target, covered + choice) }
