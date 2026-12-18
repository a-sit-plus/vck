package at.asitplus.wallet.lib.data

import at.asitplus.iso.DocRequestId
import at.asitplus.iso.DocRequestSubmissionOption
import at.asitplus.openid.dcql.DCQLCredentialQueryIdentifier
import at.asitplus.openid.dcql.DCQLCredentialSubmissionOption
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import kotlinx.serialization.Serializable

/**
 * A holder's submission instructions for fulfilling a [CredentialPresentationRequest].
 *
 * This is the boundary between matching and response creation: it carries the credentials and disclosures selected
 * by the user, but not yet the signed presentations or protocol response parameters.
 * To present without asking the user, build the default from a matching result with
 * `CredentialMatchingResult.toDefaultCredentialPresentation`, which fails if the request cannot be satisfied.
 */
@Serializable
sealed interface CredentialPresentation {

    /** The verifier request against which the submission is checked. */
    val presentationRequest: CredentialPresentationRequest

    /** DCQL submissions keyed by credential query identifier, as required for an OpenID4VP DCQL `vp_token`. */
    @Serializable
    data class DCQLPresentation(
        override val presentationRequest: CredentialPresentationRequest.DCQLRequest,
        val credentialQuerySubmissions: Map<DCQLCredentialQueryIdentifier, List<DCQLCredentialSubmissionOption<SubjectCredentialStore.StoreEntry>>>,
    ) : CredentialPresentation

    /** ISO Device Retrieval submissions keyed by document request, for creating one ISO Device Response. */
    @Serializable
    data class IsoDeviceRetrievalPresentation(
        override val presentationRequest: CredentialPresentationRequest.IsoDeviceRetrieval,
        val docRequestSubmissions: Map<DocRequestId, List<DocRequestSubmissionOption<SubjectCredentialStore.StoreEntry>>>,
    ) : CredentialPresentation
}
