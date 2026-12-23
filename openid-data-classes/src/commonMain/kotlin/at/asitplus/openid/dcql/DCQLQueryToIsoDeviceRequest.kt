package at.asitplus.openid.dcql

import at.asitplus.catchingUnwrapped
import at.asitplus.iso.DeviceRequest
import at.asitplus.iso.DocRequest
import at.asitplus.iso.DocRequestInfo
import at.asitplus.iso.ElementReference
import at.asitplus.iso.ItemsRequest
import at.asitplus.iso.UseCase
import at.asitplus.iso.forUseCases
import at.asitplus.iso.ofCombinations
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper

/**
 * Renders this DCQL query as an ISO/IEC 18013-5 [DeviceRequest] for ISO/IEC 18013-7 Annex C over the W3C Digital
 * Credentials API, requesting what the query requests (ISO/IEC FDIS 18013-5:2026, 9.2):
 *
 *  - each credential query a credential set requests is a `DocRequest`, the others are left out (OpenID4VP 1.0, 6.4.2)
 *  - `claim_sets` are alternative data elements, see [ItemsRequest.Companion.ofCombinations]
 *  - `credential_sets` are use cases, see [DeviceRequest.Companion.forUseCases]
 *  - `multiple` set to `true` is `uniqueDocSetRequired` set to `false`, which is left out otherwise, as that is
 *    equivalent to `true` in version 1.1 (9.2.4.4), and would require that version
 *  - `trusted_authorities` of type `aki` are the `issuerIdentifiers` (OpenID4VP 1.0, 6.1.1; 9.2.4)
 *  - `require_cryptographic_holder_binding` set to `false` is `nonKeyBoundSupported` (ISO/IEC FDIS 18013-5:2026,
 *    9.2.4.9), which is left out otherwise, as then only a key-bound mdoc answers the `DocRequest`
 *  - a data element queried twice is requested once, retained if any of its claims queries retains it
 *
 * Only the claims queries of the `claim_sets` options that the `DocRequest` can be answered with count for
 * `intent_to_retain` and expected `values`, as the others request nothing (OpenID4VP 1.0, 6.4.1): the queries no
 * option references, and, if only the option every other one contains is requested, the queries of the others.
 *
 * Fails instead of requesting more or other than the query: for credential queries other than `mso_mdoc` or without
 * `claims`, which request the claims mandatory to present (OpenID4VP 1.0, 6.4.1), for `credential_sets` that are all
 * optional, as ISO requires "at least one UseCase" (9.2.5), for `trusted_authorities` of another type than `aki`, for
 * expected claim `values` of a claims query that counts (OpenID4VP 1.0, 6.3), and for what
 * [ItemsRequest.Companion.ofCombinations] and [DeviceRequest.Companion.forUseCases] reject, e.g. `claim_sets` whose
 * first option has several claims of its own, which a response could mix with another option, or a credential set
 * with an option contained in another one.
 */
fun DCQLQuery.toIso180137AnnexCDeviceRequest(): DeviceRequest {
    require(requestedCredentialSetQueries.any { it.required }) {
        "An ISO DeviceRequest requires at least one use case, but every credential set is optional"
    }
    val docRequests = credentials.filter { query ->
        requestedCredentialSetQueries.any { set -> set.options.any { query.id in it } }
    }
    val docPositions = docRequests.withIndex().associate { it.value.id to it.index.toUInt() }
    val useCases = requestedCredentialSetQueries.map { set ->
        UseCase(
            mandatory = set.required,
            documentSets = set.options.map { option ->
                option.map { id -> requireNotNull(docPositions[id]) { "No credential query has the ID $id" } }
            },
        )
    }
    return DeviceRequest.forUseCases(
        docRequests = docRequests.map { it.toDocRequest() },
        useCases = useCases
    )
}

private fun DCQLCredentialQuery.toDocRequest(): DocRequest {
    require(this is DCQLIsoMdocCredentialQuery) {
        "Only mso_mdoc credential queries are supported for ISO 18013-7 Annex C, got $format"
    }
    requireNotNull(claims) {
        "ISO device requests require explicitly enumerated claims"
    }
    val issuerIdentifiers = trustedAuthorities?.flatMap { entry ->
        require(entry is DCQLTrustedAuthorityQueryEntryAuthorityKeyIdentifier) {
            "An ISO DeviceRequest can express trusted authorities of type aki only, but $id has ${entry.type}"
        }
        entry.authorityKeyIdentifiers
    }?.distinct()?.map { it.byteArray }
    val claimSetOptions = claimSets?.map { claimSetIdentifier ->
        claims.filter { it.id in claimSetIdentifier }
    } ?: listOf(claims)
    val answerableClaims = claimSetOptions.answerableClaims()
    require(answerableClaims.none { it.values != null }) {
        "An ISO DeviceRequest can not express expected values in $id"
    }
    val intentToRetain = answerableClaims.filter { it.intentToRetain == true }.toElementReferences()
    val itemsRequest = catchingUnwrapped {
        ItemsRequest.ofCombinations(
            docType = meta.doctypeValue,
            common = setOf(),
            options = claimSetOptions.map { it.toElementReferences() },
            intentToRetain = intentToRetain,
            requestInfo = DocRequestInfo(
                uniqueDocSetRequired = false.takeIf { multiple },
                issuerIdentifiers = issuerIdentifiers,
                nonKeyBoundSupported = true.takeUnless { requireCryptographicHolderBinding },
            ),
        )
    }.getOrElse {
        throw IllegalArgumentException("An ISO DeviceRequest can not request the claims of $id", it)
    }
    return DocRequest(ByteStringWrapper(itemsRequest))
}

/**
 * The claims queries of the options of these claim combinations that the `DocRequest` of
 * [ItemsRequest.Companion.ofCombinations] can be answered with: the options with only the data elements all options
 * share, if there are any, as then only these data elements are requested, and otherwise every option, the first one
 * requested and the others as its alternatives.
 */
private fun List<List<DCQLIsoMdocClaimsQuery>>.answerableClaims(): List<DCQLIsoMdocClaimsQuery> {
    val elements = map { it.toElementReferences() }
    val shared = elements.reduce { first, second -> first intersect second }
    val containedInEveryOther = filterIndexed { index, _ -> elements[index] == shared }
    return containedInEveryOther.ifEmpty { this }.flatten()
}

private fun List<DCQLIsoMdocClaimsQuery>.toElementReferences() = map { it.toElementReference() }.toSet()

private fun DCQLIsoMdocClaimsQuery.toElementReference() = ElementReference(namespace, claimName)
