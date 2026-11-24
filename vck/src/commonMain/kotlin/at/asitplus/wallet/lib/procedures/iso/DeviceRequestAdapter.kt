package at.asitplus.wallet.lib.procedures.iso

import at.asitplus.iso.DeviceRequest
import at.asitplus.iso.IsoMdocCredential
import at.asitplus.iso.checkAcceptedDocuments
import at.asitplus.wallet.lib.procedures.dcql.DCQLQueryAdapter
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.ValidatedCredential
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import at.asitplus.wallet.lib.validation.authorityKeyIdentifiers
import kotlin.jvm.JvmInline

/**
 * Adapts the documents of a response to the rules of the ISO/IEC 18013-5 [deviceRequest] they answer, see
 * [DeviceRequest.checkAcceptedDocuments], as [DCQLQueryAdapter] adapts the presentations of a DCQL query.
 */
@JvmInline
value class DeviceRequestAdapter(val deviceRequest: DeviceRequest) {

    /**
     * Whether the accepted [documents] of a response satisfy [deviceRequest], see
     * [DeviceRequest.checkAcceptedDocuments]: some document requests satisfy its use cases, each answered by its own
     * document (ISO/IEC DIS 18013-5:2026, 10.2.4, 10.2.8 step 1).
     *
     * Only accepted documents count: a rejected one counts as if it had not been returned, so the response is only
     * rejected if the request can not be satisfied without it. Only issuer-signed data elements count, as only these
     * are attested by the issuer, and error codes instead of data elements (ISO/IEC 18013-5:2021, 8.3.2.1.2.2) do not
     * satisfy a request. `issuerIdentifiers` match the certificates of the issuer the validation vouches for, see
     * [ValidatedCredential.issuerChain].
     */
    fun checkAcceptedDocuments(documents: List<ValidatedPresentation.MdocDocument>): CheckOutcome =
        deviceRequest.checkAcceptedDocuments(documents.map { it.toIsoMdocCredential() }).fold(
            onSuccess = { CheckOutcome.Passed },
            onFailure = { CheckOutcome.Failed(it) },
        )
}

/**
 * This accepted document as the rules of a [DeviceRequest] see it, with the authority key identifiers of the
 * [ValidatedCredential.issuerChain] of its credential.
 */
internal fun ValidatedPresentation.MdocDocument.toIsoMdocCredential() = IsoMdocCredential.of(
    docType = document.docType,
    issuerSigned = document.issuerSigned,
    authorityKeyIdentifiers = credential.authorityKeyIdentifiers,
)
