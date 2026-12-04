package at.asitplus.wallet.lib.data

import at.asitplus.iso.DeviceRequest
import at.asitplus.iso.DocRequestId
import at.asitplus.iso.DocRequestSubmissionOption
import at.asitplus.openid.dcql.DCQLCredentialQueryIdentifier
import at.asitplus.openid.dcql.DCQLCredentialSubmissionOption
import at.asitplus.openid.dcql.DCQLQuery
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.jvm.JvmInline

/**
 * Query-language-independent representation of a verifier's credential requirements.
 *
 * A request describes what may satisfy the verifier; it does not contain the holder's choice. Match it against the
 * credential store to present candidates to the user, then call the subtype's `toCredentialPresentation` overload
 * with the selected submissions. Calling [toCredentialPresentation] without a selection asks the holder to derive a
 * default submission while creating the response.
 */
@Serializable(with = CredentialPresentationRequestSerializer::class)
sealed interface CredentialPresentationRequest {

    @Deprecated(
        "Use CredentialMatchingResult.toDefaultCredentialPresentation as a parameter",
        level = DeprecationLevel.ERROR
    )
    fun toCredentialPresentation(): CredentialPresentation

    /** Credential requirements expressed as a DCQL query, as used by OpenID4VP. */
    @Serializable
    @JvmInline
    value class DCQLRequest(
        @SerialName(SerialNames.DCQL_QUERY)
        val dcqlQuery: DCQLQuery
    ) : CredentialPresentationRequest {
        @Deprecated(
            "Use CredentialMatchingResult.toDefaultCredentialPresentation as a parameter",
            level = DeprecationLevel.ERROR
        )
        override fun toCredentialPresentation(): CredentialPresentation = throw NotImplementedError()

        fun toCredentialPresentation(
            credentialQuerySubmissions: Map<DCQLCredentialQueryIdentifier, List<DCQLCredentialSubmissionOption<SubjectCredentialStore.StoreEntry>>>
        ): CredentialPresentation = CredentialPresentation.DCQLPresentation(
            presentationRequest = this,
            credentialQuerySubmissions = credentialQuerySubmissions
        )

        object SerialNames {
            const val DCQL_QUERY = "dcqlQuery"
        }

    }

    /** Device Retrieval according to ISO 18013-5, used for proximity and ISO 18013-7 Annex C over DCAPI. */
    @Serializable
    data class IsoDeviceRetrieval(
        @SerialName(SerialNames.DEVICE_REQUEST)
        val deviceRequest: DeviceRequest
    ) : CredentialPresentationRequest {
        @Deprecated(
            "Use CredentialMatchingResult.toDefaultCredentialPresentation as a parameter",
            level = DeprecationLevel.ERROR
        )
        override fun toCredentialPresentation(): CredentialPresentation = throw NotImplementedError()

        object SerialNames {
            const val DEVICE_REQUEST = "deviceRequest"
        }

        fun toCredentialPresentation(
            docRequestSubmissions: Map<DocRequestId, List<DocRequestSubmissionOption<SubjectCredentialStore.StoreEntry>>>,
        ): CredentialPresentation = CredentialPresentation.IsoDeviceRetrievalPresentation(
            presentationRequest = this,
            docRequestSubmissions = docRequestSubmissions
        )
    }
}
