package at.asitplus.openid.dcql

import at.asitplus.data.NonEmptyList.Companion.toNonEmptyList
import at.asitplus.openid.CredentialFormatEnum
import at.asitplus.testballoon.matrix.matrixSuite
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.property.Arb
import io.kotest.property.arbitrary.arbitrary
import io.kotest.property.arbitrary.boolean
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.set
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

private const val NAMESPACE = "org.iso.18013.5.1"
private const val ITERATIONS = 512

/** Few formats, types and claims, so that credentials often match several credential queries. */
private val formats = listOf(CredentialFormatEnum.MSO_MDOC, CredentialFormatEnum.DC_SD_JWT)
private val types = listOf("org.example.a", "org.example.b")
private val names = listOf("w", "x", "y", "z")

private fun valueOf(name: String) = "value of $name"

/** A credential of the holder, in [format], of [type], with top-level [claims], in [NAMESPACE] for an mdoc. */
private class HeldCredential(
    val format: CredentialFormatEnum,
    val type: String,
    val claims: Map<String, JsonElement>,
) {
    fun toDCQLCredential(): DCQLCredential = when (format) {
        CredentialFormatEnum.MSO_MDOC -> DCQLIsoMdocCredential(
            claimStructure = DCQLCredentialClaimStructure.IsoMdocStructure(mapOf(NAMESPACE to claims)),
            documentType = type,
            satisfiesCryptographicHolderBinding = true,
            authorityKeyIdentifiers = listOf(),
        )

        else -> DCQLSdJwtCredential(
            claimStructure = DCQLCredentialClaimStructure.JsonBasedStructure(JsonObject(claims)),
            type = type,
            satisfiesCryptographicHolderBinding = true,
            authorityKeyIdentifiers = listOf(),
        )
    }

    /** The credential the holder presents for [matchingResult]: with the claims it discloses only. */
    fun presented(matchingResult: DCQLCredentialQueryMatchingResult): HeldCredential {
        val disclosed = when (matchingResult) {
            DCQLCredentialQueryMatchingResult.AllClaimsMatchingResult -> claims.keys
            DCQLCredentialQueryMatchingResult.AllMandatoryClaimsMatchingResult -> setOf()
            is DCQLCredentialQueryMatchingResult.ClaimsQueryResults -> matchingResult.claimsQueryResults.flatMap {
                when (it) {
                    is DCQLClaimsQueryResult.IsoMdocResult -> listOf(it.claimName)
                    is DCQLClaimsQueryResult.JsonResult -> it.selectedClaims.map { claim ->
                        (claim.path.single() as DCQLClaimsPathPointerSegment.NameSegment).name
                    }
                }
            }.toSet()
        }
        return HeldCredential(format, type, claims.filterKeys { it in disclosed })
    }

    override fun toString() = "$format $type ${claims.keys}"
}

private val heldCredentials = arbitrary {
    HeldCredential(
        format = Arb.element(formats).bind(),
        type = Arb.element(types).bind(),
        claims = Arb.set(Arb.element(names), 2..names.size).bind().associateWith { JsonPrimitive(valueOf(it)) },
    )
}

/** No expected values, or ones that match the value of the claim in the credentials, another one, or both. */
private fun expectedValues(name: String) = Arb.element<List<DCQLExpectedClaimValue>?>(
    null,
    null,
    listOf(DCQLExpectedClaimValue.StringValue(valueOf(name))),
    listOf(DCQLExpectedClaimValue.StringValue("other")),
    listOf(DCQLExpectedClaimValue.StringValue("other"), DCQLExpectedClaimValue.StringValue(valueOf(name))),
)

private fun claimsQuery(format: CredentialFormatEnum, name: String, values: List<DCQLExpectedClaimValue>?) =
    when (format) {
        CredentialFormatEnum.MSO_MDOC -> DCQLIsoMdocClaimsQuery(
            id = DCQLClaimsQueryIdentifier(name),
            values = values,
            path = DCQLClaimsPathPointer(NAMESPACE, name),
        )

        else -> DCQLJsonClaimsQuery(
            id = DCQLClaimsQueryIdentifier(name),
            values = values,
            path = DCQLClaimsPathPointer(name),
        )
    }

/** A credential query [id] for an mdoc or an SD-JWT, of all mandatory claims or up to three, maybe with claim sets. */
private fun credentialQueries(id: String) = arbitrary {
    val format = Arb.element(formats).bind()
    val type = Arb.element(types).bind()
    val claimNames = if (Arb.int(0..3).bind() == 0) null else Arb.set(Arb.element(names), 1..3).bind().toList()
    val claimSets = if (claimNames != null && Arb.boolean().bind()) {
        Arb.list(Arb.set(Arb.element(claimNames), 1..claimNames.size), 1..2).bind()
            .map { set -> set.map { DCQLClaimsQueryIdentifier(it) } }
    } else null
    DCQLCredentialQuery(
        id = DCQLCredentialQueryIdentifier(id),
        format = format,
        meta = when (format) {
            CredentialFormatEnum.MSO_MDOC -> DCQLIsoMdocCredentialMetadataAndValidityConstraints(doctypeValue = type)
            else -> DCQLSdJwtCredentialMetadataAndValidityConstraints(vctValues = listOf(type))
        },
        claims = claimNames?.map { claimsQuery(format, it, expectedValues(it).bind()) }
            ?.let { DCQLClaimsQueryList(it.toNonEmptyList()) },
        claimSets = claimSets?.toNonEmptyList(),
        multiple = Arb.boolean().bind(),
    )
}

/** A credential set query of one or two options of the credential queries [ids]. */
private fun credentialSetQueries(ids: List<String>) = arbitrary {
    DCQLCredentialSetQuery(
        options = Arb.list(Arb.set(Arb.element(ids), 1..ids.size), 1..2).bind()
            .map { set -> set.map { DCQLCredentialQueryIdentifier(it) } }
            .toNonEmptyList(),
        required = Arb.boolean().bind(),
    )
}

/** A [query] of up to three credential queries, maybe with credential sets, and the [credentials] of a holder. */
private class Scenario(val query: DCQLQuery, val credentials: List<HeldCredential>) {
    override fun toString() = "query=$query credentials=$credentials"
}

private val scenarios = arbitrary {
    val ids = (0 until Arb.int(1..3).bind()).map { "q$it" }
    val credentialSets = if (Arb.boolean().bind()) Arb.list(credentialSetQueries(ids), 1..2).bind() else null
    val query = DCQLQuery(
        credentials = DCQLCredentialQueryList(ids.map { credentialQueries(it).bind() }.toNonEmptyList()),
        credentialSets = credentialSets?.toNonEmptyList(),
    )
    Scenario(query, Arb.list(heldCredentials, 2..6).bind())
}

/**
 * Every submission the holder may make: credential queries that satisfy the credential sets, see
 * [DCQLQuery.checkCredentialSetQueryRequirements], each with one credential that matches it, see
 * [DCQLQuery.findCredentialQueryMatches], or all of them if it allows `multiple`, presented with the claims their
 * match discloses only, in every combination of such credentials.
 */
private fun Scenario.holderSubmissions(): List<Map<DCQLCredentialQueryIdentifier, List<HeldCredential>>> {
    val matches = query.findCredentialQueryMatches(credentials.map { it.toDCQLCredential() }).credentialQueryMatches
    return query.credentials.toList().subsets()
        .filter { submitted -> query.checkCredentialSetQueryRequirements(submitted.map { it.id }.toSet()).isSuccess }
        .flatMap { submitted ->
            submitted.map { credentialQuery ->
                val presented = matches[credentialQuery.id].orEmpty()
                    .map { credentials[it.first.toInt()].presented(it.second) }
                presented.map { listOf(it) } + listOfNotNull(presented.takeIf { credentialQuery.multiple && it.size > 1 })
            }.combinations().map { presentations -> submitted.map { it.id }.zip(presentations).toMap() }
        }
}

private fun <T> List<T>.subsets(): List<List<T>> =
    fold(listOf(listOf())) { subsets, element -> subsets + subsets.map { it + element } }

/** Each combination of one entry of each list. */
private fun <T> List<List<T>>.combinations(): List<List<T>> =
    fold(listOf(listOf())) { combinations, entries -> combinations.flatMap { chosen -> entries.map { chosen + it } } }

/**
 * Properties of the rules of a [DCQLQuery] over generated queries and credentials, see [Scenario]: what the holder may
 * submit, the verifier accepts, as both apply the same rules (OpenID4VP 1.0, 6.4).
 */
val DCQLQueryHolderVerifierPropertyTest by matrixSuite {

    "the verifier accepts every submission the holder may make" - {
        property(scenarios, iterations = ITERATIONS) test { scenario ->
            val submissions = scenario.holderSubmissions()

            val failures = submissions.mapNotNull { submission ->
                scenario.query.checkSubmissionRequirements(
                    dcqlQueryResponse = DCQLQueryResponse(
                        submission.mapValues { entry -> entry.value.map { it.toDCQLCredential() } }
                    ),
                    parseIsoMdocCredential = { it as DCQLIsoMdocCredential },
                    parseSdJwtCredential = { it as DCQLSdJwtCredential },
                    parseVcJwsCredential = { it as DCQLVcJwsCredential },
                ).exceptionOrNull()
            }

            failures.shouldBeEmpty()
        }
    }
}
