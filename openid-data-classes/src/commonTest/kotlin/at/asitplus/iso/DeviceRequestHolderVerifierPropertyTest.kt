package at.asitplus.iso

import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.subsetOf
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.arbitrary
import io.kotest.property.arbitrary.boolean
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.list

private const val NAMESPACE = "org.iso.18013.5.1"
private const val ITERATIONS = 512

/** Few docTypes, data elements and authorities, so that credentials often answer several document requests. */
private val docTypes = listOf("org.example.a", "org.example.b")
private val names = listOf("a", "b", "c", "d")
private val authorities = listOf(byteArrayOf(1), byteArrayOf(2))

private fun element(name: String) = ElementReference(NAMESPACE, name)

private fun item(name: String, digestId: UInt) = IssuerSignedItem(
    digestId = digestId,
    random = ByteArray(16),
    elementIdentifier = name,
    elementValue = "value of $name",
)

private val authorityIndices = subsetOf(authorities.indices.toList(), 0..2)

/** Mostly no issuer identifiers, so that credentials often answer a request. */
private val requestedAuthorityIndices = arbitrary {
    if (Arb.int(0..2).bind() == 0) subsetOf(authorities.indices.toList(), 1..2).bind() else setOf()
}

/**
 * A request for one or two data elements, each with up to two alternative element sets, maybe of some issuers, and maybe
 * accepting several documents.
 */
private val itemsRequests = arbitrary {
    val requested = subsetOf(names, 1..2).bind().toList()
    val alternatives = requested.mapNotNull { name ->
        Arb.list(subsetOf(names, 1..2), 0..2).bind().ifEmpty { null }?.let { sets ->
            AlternativeDataElementsSet(element(name), sets.map { set -> set.map { element(it) } })
        }
    }
    val issuerIdentifiers = requestedAuthorityIndices.bind().map { authorities[it].copyOf() }
    val uniqueDocSetRequired = Arb.element(listOf(null, true, false)).bind()
    ItemsRequest(
        docType = Arb.element(docTypes).bind(),
        namespaces = mapOf(NAMESPACE to ItemsRequestList(requested.map { SingleItemsRequest(it, false) })),
        requestInfo = if (alternatives.isEmpty() && issuerIdentifiers.isEmpty() && uniqueDocSetRequired == null) null
        else DocRequestInfo(
            alternativeDataElements = alternatives.ifEmpty { null },
            uniqueDocSetRequired = uniqueDocSetRequired,
            issuerIdentifiers = issuerIdentifiers.ifEmpty { null },
        ),
    )
}

/** A use case of one or two document sets of the [count] document requests. */
private fun useCases(count: Int) = arbitrary {
    UseCase(
        mandatory = Arb.boolean().bind(),
        documentSets = Arb.list(subsetOf((0 until count).toList(), 1..count), 1..2).bind()
            .map { set -> set.sorted().map { it.toUInt() } },
    )
}

private fun credential(docType: String, elementNames: Set<String>, authorityIndices: Set<Int>) = IsoMdocCredential(
    docType = docType,
    issuerSignedItems = elementNames.withIndex().associate { element(it.value) to item(it.value, it.index.toUInt()) },
    authorityKeyIdentifiers = authorityIndices.map { authorities[it].copyOf() },
)

private val credentials = arbitrary {
    credential(
        docType = Arb.element(docTypes).bind(),
        elementNames = subsetOf(names, 2..names.size).bind(),
        authorityIndices = authorityIndices.bind(),
    )
}

/** A document that mostly answers one of [itemsRequests]: of its docType, with its requested data elements. */
private fun documents(itemsRequests: List<ItemsRequest>) = arbitrary {
    val itemsRequest = Arb.element(itemsRequests).bind()
    val requested = itemsRequest.namespaces.values.flatMap { list -> list.entries.map { it.dataElementIdentifier } }
    credential(
        docType = itemsRequest.docType,
        elementNames = requested.toSet() + subsetOf(names, 0..2).bind(),
        authorityIndices = authorityIndices.bind(),
    )
}

/**
 * A [request] of up to three document requests, maybe with use cases, the [credentials] of a holder, and [documents]
 * of a response.
 */
private class Scenario(
    val request: DeviceRequest,
    val credentials: List<IsoMdocCredential>,
    val documents: List<IsoMdocCredential>,
) {
    override fun toString() = "docRequests=${request.docRequests.map { it.itemsRequest.value }} " +
            "useCases=${request.deviceRequestInfo?.value?.useCases} credentials=$credentials documents=$documents"
}

private val scenarios = arbitrary {
    val itemsRequests = Arb.list(itemsRequests, 1..3).bind()
    val useCases = if (Arb.boolean().bind()) Arb.list(useCases(itemsRequests.size), 1..2).bind() else null
    val request = DeviceRequest(
        parsedVersion = if (useCases == null) IsoConstants.VERSION_1_0 else IsoConstants.VERSION_1_1,
        docRequests = itemsRequests.map { DocRequest(ByteStringWrapper(it)) }.toTypedArray(),
        deviceRequestInfo = useCases?.let { ByteStringWrapper(DeviceRequestInfo(useCases = it)) },
    )
    Scenario(request, Arb.list(credentials, 1..4).bind(), Arb.list(documents(itemsRequests), 1..3).bind())
}

/** The document request [id] answered with [credential], disclosing the data elements of its [match]. */
private class Answer(val id: DocRequestId, val credential: IsoMdocCredential, val match: DocRequestMatch) {
    /** The document the holder returns: the credential with the disclosed issuer-signed items only. */
    fun document() = IsoMdocCredential(
        docType = credential.docType,
        issuerSignedItems = match.disclosedItems,
        authorityKeyIdentifiers = credential.authorityKeyIdentifiers,
    )
}

/** Each answer of a credential that matches a document request, see [DeviceRequest.findDocRequestMatches]. */
private fun Scenario.answers(): List<Answer> =
    request.findDocRequestMatches(credentials).docRequestMatches.flatMap { entry ->
        entry.value.map { Answer(entry.key, credentials[it.first.toInt()], it.second) }
    }

/**
 * Every submission the holder may make: document requests that satisfy the use cases, see
 * [DeviceRequest.checkUseCaseRequirements], each answered by a credential that matches it, or by all of them if it
 * accepts several documents, in every combination of such answers.
 */
private fun Scenario.holderSubmissions(): List<List<Answer>> {
    val answers = answers().groupBy { it.id }
    return request.docRequestIds.subsets()
        .filter { request.checkUseCaseRequirements(it.toSet()).isSuccess }
        .flatMap { submitted ->
            submitted.map { id ->
                val matching = answers[id].orEmpty()
                val all = if (request.acceptsSeveralDocuments(id) && matching.size > 1) listOf(matching) else listOf()
                matching.map { listOf(it) } + all
            }.combinations().map { it.flatten() }
        }
}

private fun DeviceRequest.acceptsSeveralDocuments(id: DocRequestId) =
    itemsRequest(id).requestInfo?.uniqueDocSetRequired == false

/**
 * Whether [documents] answer the document requests of a submission the holder may make, see
 * [DeviceRequest.checkUseCaseRequirements], one document each, or several if it accepts them, see
 * [ItemsRequest.isAnsweredBy]: the brute force of [DeviceRequest.checkAcceptedDocuments], trying every assignment of a
 * document request to each document.
 */
private fun DeviceRequest.isSubmissionAnsweredBy(documents: List<IsoMdocCredential>): Boolean =
    docRequestIds.subsets()
        .filter { checkUseCaseRequirements(it.toSet()).isSuccess }
        .any { submitted ->
            documents.map { submitted }.combinations().any { ids ->
                ids.indices.all { itemsRequest(ids[it]).isAnsweredBy(documents[it]) } && submitted.all { id ->
                    val count = ids.count { it == id }
                    count == 1 || (count > 1 && acceptsSeveralDocuments(id))
                }
            }
        }

private fun <T> List<T>.subsets(): List<List<T>> =
    fold(listOf(listOf())) { subsets, element -> subsets + subsets.map { it + element } }

/** Each combination of one entry of each list. */
private fun <T> List<List<T>>.combinations(): List<List<T>> =
    fold(listOf(listOf())) { combinations, entries -> combinations.flatMap { chosen -> entries.map { chosen + it } } }

/**
 * Properties of the rules of a [DeviceRequest] over generated requests and credentials, see [Scenario]: what the holder
 * may submit, the holder and the verifier accept, as both apply the same rules (ISO/IEC DIS 18013-5:2026, 10.2.4,
 * 10.2.5, 10.2.8).
 */
val DeviceRequestHolderVerifierPropertyTest by matrixSuite {

    "the verifier accepts every submission the holder may make, in any order of its documents" - {
        property(scenarios, iterations = ITERATIONS) test { scenario ->
            val submissions = scenario.holderSubmissions().flatMap { listOf(it, it.reversed()) }

            val failures = submissions.mapNotNull { answers ->
                scenario.request.checkAcceptedDocuments(answers.map { it.document() }).exceptionOrNull()
            }

            failures.shouldBeEmpty()
        }
    }

    "the verifier accepts exactly the documents that answer a submission the holder may make" - {
        property(scenarios, iterations = ITERATIONS) test { scenario ->
            val expected = scenario.request.isSubmissionAnsweredBy(scenario.documents)

            val result = scenario.request.checkAcceptedDocuments(scenario.documents)

            result.isSuccess shouldBe expected
        }
    }

    "the holder accepts the disclosure of each match" - {
        property(scenarios, iterations = ITERATIONS) test { scenario ->
            val answers = scenario.answers()

            val failures = answers.mapNotNull {
                scenario.request.itemsRequest(it.id).checkDisclosure(it.credential, it.match.disclosedItems.keys)
                    .exceptionOrNull()
            }

            failures.shouldBeEmpty()
        }
    }
}
