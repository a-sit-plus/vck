package at.asitplus.iso

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.kotest.property.Arb
import io.kotest.property.arbitrary.bind
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.set
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray

private const val NAMESPACE = "org.iso.18013.5.1"
private const val DOC_TYPE = "org.iso.18013.5.1.mDL"
private const val ITERATIONS = 256

/** Few names, so that options often share data elements, contain each other, or are equal. */
private val names = listOf("a", "b", "c", "d")

/**
 * The inputs of [ItemsRequest.Companion.ofCombinations], by data element name, in [NAMESPACE], and what DCQL
 * requests with them: one of the [options], each with the [common] data elements (OpenID4VP 1.0, 6.4.1).
 */
private class Combinations(
    val common: Set<String>,
    val options: List<Set<String>>,
    val intentToRetain: Set<String>,
) {
    /** The data elements all options share. */
    val shared: Set<String> = options.reduce { first, second -> first intersect second }

    /** The data elements of each option, with the common ones. */
    val responses: Set<Set<String>> = options.map { common + it }.toSet()

    /**
     * The common and shared data elements, if an option has no other ones, i.e. every other option contains it, as
     * for data elements requested if available: then only these are requested, as ISO has no optional data elements.
     */
    val containedInEveryOther: Set<String>? =
        (common + shared).takeIf { options.any { option -> (option - common).all { it in shared } } }

    /** The data elements of the first option apart from the common and shared ones. */
    val firstOwn: Set<String> = options.first() - common - shared

    /** The same request, with the data elements all options share moved to the common ones. */
    fun withSharedInCommon() = Combinations(common + shared, options.map { it - shared }, intentToRetain)

    fun withoutIntentToRetain() = Combinations(common, options, setOf())

    fun ofCombinations() = catchingUnwrapped {
        ItemsRequest.ofCombinations(
            docType = DOC_TYPE,
            common = common.elements(),
            options = options.map { it.elements() },
            intentToRetain = intentToRetain.elements(),
        )
    }

    override fun toString() = "common=$common options=$options intentToRetain=$intentToRetain"
}

private fun Set<String>.elements() = mapTo(linkedSetOf()) { ElementReference(NAMESPACE, it) }

private val combinations = Arb.bind(
    Arb.set(Arb.element(names), 0..2),
    Arb.list(Arb.set(Arb.element(names), 0..3), 1..4),
    Arb.set(Arb.element(names), 0..2),
) { common, options, intentToRetain -> Combinations(common, options, intentToRetain) }

/** The names of the data elements requested in the `NameSpaces` of this request. */
private val ItemsRequest.requestedNames: List<String>
    get() = namespaces.values.flatMap { list -> list.entries.map { it.dataElementIdentifier } }

/**
 * The names of the data elements of each response that satisfies this request: for each requested data element, the
 * element itself or all data elements of one of its alternative element sets (ISO/IEC DIS 18013-5:2026, 10.2.8
 * step 1d), each data element once (ibid., 10.2.4).
 */
private fun ItemsRequest.acceptedResponses(): Set<Set<String>> {
    val alternatives = requestInfo?.alternativeDataElements.orEmpty()
    return requestedNames.fold(setOf(setOf<String>())) { responses, name ->
        val alternativeSets = alternatives.filter { it.requestedElement.dataElementIdentifier == name }
            .flatMap { it.alternativeElementSets }
            .map { set -> set.map { it.dataElementIdentifier } }
        val choices = listOf(listOf(name)) + alternativeSets
        responses.flatMap { response -> choices.map { response + it } }.toSet()
    }
}

/**
 * Properties of [ItemsRequest.Companion.ofCombinations] over generated common data elements, options and data elements
 * to retain, see [Combinations].
 */
val ItemsRequestCombinationsPropertyTest by matrixSuite {

    "accepts exactly the options, or only the one every other one contains" - {
        property(combinations, iterations = ITERATIONS) test { input ->
            val expected = input.containedInEveryOther?.let { setOf(it) } ?: input.responses

            val result = input.ofCombinations()

            result.getOrNull()?.acceptedResponses()?.let { it shouldBe expected }
        }
    }

    "requests the first option, or the one every other one contains" - {
        property(combinations, iterations = ITERATIONS) test { input ->
            val expected = input.containedInEveryOther ?: (input.common + input.options.first())

            val result = input.ofCombinations()

            result.getOrNull()?.requestedNames?.toSet()?.let { it shouldBe expected }
        }
    }

    "fails only for nothing requested or a first option of several data elements of its own" - {
        property(combinations, iterations = ITERATIONS) test { input ->
            val withoutRetention = input.withoutIntentToRetain()
            val expressible = withoutRetention.containedInEveryOther?.isNotEmpty()
                ?: (withoutRetention.firstOwn.size <= 1)

            val result = withoutRetention.ofCombinations()

            result.isSuccess shouldBe expressible
            result.exceptionOrNull()?.shouldBeInstanceOf<IllegalArgumentException>()
        }
    }

    "retains the data elements to retain, and alternatives like the data element they replace" - {
        property(combinations, iterations = ITERATIONS) test { input ->
            val retained = input.intentToRetain

            val result = input.ofCombinations()

            result.getOrNull()?.apply {
                namespaces.values.flatMap { it.entries }.forEach {
                    it.intentToRetain shouldBe (it.dataElementIdentifier in retained)
                }
                requestInfo?.alternativeDataElements.orEmpty().forEach { set ->
                    val requestedRetained = set.requestedElement.dataElementIdentifier in retained
                    set.alternativeElementSets.flatten().forEach {
                        (it.dataElementIdentifier in retained) shouldBe requestedRetained
                    }
                }
            }
        }
    }

    "requests the same with the data elements all options share as common ones" - {
        property(combinations, iterations = ITERATIONS) test { input ->
            val moved = input.withSharedInCommon()

            val result = input.ofCombinations()
            val movedResult = moved.ofCombinations()

            movedResult.isSuccess shouldBe result.isSuccess
            movedResult.getOrNull() shouldBe result.getOrNull()
        }
    }

    "encodes each request it builds to CBOR that decodes to the same request" - {
        property(combinations, iterations = ITERATIONS) test { input ->
            val itemsRequest = input.ofCombinations().getOrNull()

            val decoded = itemsRequest?.let {
                coseCompliantSerializer.decodeFromByteArray<ItemsRequest>(coseCompliantSerializer.encodeToByteArray(it))
            }

            decoded shouldBe itemsRequest
        }
    }
}
