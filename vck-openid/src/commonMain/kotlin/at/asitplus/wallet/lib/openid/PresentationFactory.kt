package at.asitplus.wallet.lib.openid

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.OpenIdConstants.VP_TOKEN
import at.asitplus.openid.VpFormatsSupported
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.wallet.lib.agent.Holder
import at.asitplus.wallet.lib.agent.PresentationException
import at.asitplus.wallet.lib.agent.PresentationRequestParameters
import at.asitplus.wallet.lib.agent.PresentationResponseParameters
import at.asitplus.wallet.lib.agent.PresentationResponseParameters.DCQLParameters
import at.asitplus.wallet.lib.agent.PresentationResponseParameters.DeviceRetrievalParameters
import at.asitplus.wallet.lib.data.CredentialPresentation
import at.asitplus.wallet.lib.extensions.getEncryptionTargetKey
import at.asitplus.wallet.lib.oidvci.OAuth2Exception
import at.asitplus.wallet.lib.oidvci.OAuth2Exception.*

internal class PresentationFactory {

    private val dcApiSessionTranscript = DcApiSessionTranscriptCalculator()
    private val urlSessionTranscript = UrlSessionTranscriptCalculator()

    suspend fun createPresentation(
        state: AuthorizationResponsePreparationState,
        holder: Holder,
        credentialPresentation: CredentialPresentation,
    ): KmmResult<PresentationResponseParameters> = catching {
        state.request.parameters.verifyResponseType()
        val nonce = requireNotNull(state.request.parameters.nonce) {
            "nonce parameter is missing in ${state.request.parameters}"
        }
        if (credentialPresentation is CredentialPresentation.IsoDeviceRetrievalPresentation) {
            throw InvalidRequest("ISO Device Retrieval responses are not OpenID4VP presentations")
        }
        val sessionTranscriptCallback = suspend {
            calcSessionTranscript(
                clientId = state.request.parameters.clientId,
                responseUrl = state.request.parameters.responseUrl ?: state.request.parameters.redirectUrlExtracted,
                nonce = nonce,
                dcApiRequestCallingOrigin = state.dcApiCallingOrigin,
                recipientKey = if (state.responseRequiresEncryption)
                    requireNotNull(state.jsonWebKeys?.getEncryptionTargetKey()) {
                        "Could not load recipient key but response requires encryption"
                    }
                else null
            )
        }
        val vpRequestParams = PresentationRequestParameters(
            nonce = nonce,
            audience = state.audience,
            transactionData = state.request.parameters.transactionData,
            calcIsoSessionTranscript = sessionTranscriptCallback,
        )

        holder.createPresentation(
            request = vpRequestParams,
            credentialPresentation = credentialPresentation,
        ).getOrElse {
            throw AccessDenied("Could not create presentation", it)
        }.also { presentation ->
            state.clientMetadata?.vpFormatsSupported?.verifyFormatSupport(presentation)
        }
    }

    private fun VpFormatsSupported.verifyFormatSupport(
        presentation: PresentationResponseParameters,
    ) {
        when (presentation) {
            is DCQLParameters -> presentation.verifyFormatSupport(this)
            is DeviceRetrievalParameters ->
                throw InvalidRequest("ISO Device Retrieval responses are not OpenID4VP presentations")
        }
    }

    internal suspend fun calcSessionTranscript(
        clientId: String? = null,
        responseUrl: String? = null,
        nonce: String,
        dcApiRequestCallingOrigin: String? = null,
        recipientKey: JsonWebKey? = null
    ) = if (dcApiRequestCallingOrigin != null) {
        dcApiSessionTranscript(
            clientId = clientId,
            nonce = nonce,
            responseUrl = responseUrl,
            clientIdRequired = clientId != null,
            origin = dcApiRequestCallingOrigin,
            recipientKey = recipientKey,
        )
    } else if (clientId != null && responseUrl != null) {
        urlSessionTranscript(
            clientId = clientId,
            nonce = nonce,
            responseUrl = responseUrl,
            clientIdRequired = true,
            origin = dcApiRequestCallingOrigin,
            recipientKey = recipientKey,
        )
    } else {
        throw PresentationException("Neither dcApiRequest nor clientId is set")
    }

    @Throws(OAuth2Exception::class)
    private fun AuthenticationRequestParameters.verifyResponseType() {
        if (responseType == null || !responseType!!.contains(VP_TOKEN)) {
            throw InvalidRequest("response_type invalid: $responseType")
        }
    }

    /**
     * Rejects [this] if the verifier does not accept the algorithms of a presentation, see [acceptsAlgorithmsOf]: only
     * happens for a credential [OpenId4VpHolder.getMatchingCredentials] did not return, or for a holder that signs with
     * another algorithm than its key's.
     */
    @Throws(OAuth2Exception::class)
    private fun DCQLParameters.verifyFormatSupport(supportedFormats: VpFormatsSupported) =
        verifiablePresentations.values.flatten().forEach {
            if (!supportedFormats.acceptsAlgorithmsOf(it)) {
                throw RegistrationValueNotSupported("incompatible algorithms: $supportedFormats")
            }
        }
}
