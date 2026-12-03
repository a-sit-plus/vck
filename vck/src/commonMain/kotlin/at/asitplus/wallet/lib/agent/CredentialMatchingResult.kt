package at.asitplus.wallet.lib.agent

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.wallet.lib.data.CredentialPresentation
import at.asitplus.wallet.lib.data.CredentialPresentationRequest

/**
 * Result of matching a [CredentialPresentationRequest] against the holder's available credentials.
 *
 * The paired [presentationRequest] and [matchingResult] preserve the request language's selection rules. Applications
 * inspect the corresponding subtype, obtain user consent, and turn the chosen matches into a credential presentation;
 * this object itself is neither a submission nor a protocol response.
 */
sealed interface CredentialMatchingResult<Credential : Any> {
    val presentationRequest: CredentialPresentationRequest
    val matchingResult: HolderPresentationRequestMatchingResult<Credential>
}

data class DCQLMatchingResult<Credential : Any>(
    override val presentationRequest: CredentialPresentationRequest.DCQLRequest,
    override val matchingResult: HolderDCQLQueryMatchingResult<Credential>,
) : CredentialMatchingResult<Credential>

data class IsoDeviceRetrievalMatchingResult<Credential : Any>(
    override val presentationRequest: CredentialPresentationRequest.IsoDeviceRetrieval,
    override val matchingResult: HolderIsoDeviceRetrievalQueryMatchingResult<Credential>,
) : CredentialMatchingResult<Credential>

fun CredentialMatchingResult<SubjectCredentialStore.StoreEntry>.toDefaultCredentialPresentation(
): KmmResult<CredentialPresentation> = catching {
    when (this) {
        is DCQLMatchingResult -> presentationRequest.toCredentialPresentation(
            matchingResult.toDefaultSubmission().getOrThrow()
        )

        is IsoDeviceRetrievalMatchingResult -> presentationRequest.toCredentialPresentation(
            matchingResult.toDefaultSubmission().getOrThrow()
        )
    }
}