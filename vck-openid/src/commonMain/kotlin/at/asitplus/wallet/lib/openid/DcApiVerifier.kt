package at.asitplus.wallet.lib.openid

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.dcapi.DCAPIHandover
import at.asitplus.dcapi.DCAPIHandover.Companion.TYPE_DCAPI
import at.asitplus.dcapi.DCAPIInfo
import at.asitplus.dcapi.DCAPIResponse
import at.asitplus.dcapi.DigitalCredentialInterface
import at.asitplus.dcapi.IsoMdocResponse
import at.asitplus.dcapi.OpenId4VpResponse
import at.asitplus.dcapi.SessionTranscriptContentHashable
import at.asitplus.dcapi.request.IsoMdocRequest
import at.asitplus.dcapi.request.verifier.CredentialRequestOptions
import at.asitplus.dcapi.request.verifier.DigitalCredentialGetRequest
import at.asitplus.dcapi.request.verifier.DigitalCredentialGetRequest.*
import at.asitplus.dcapi.request.verifier.DigitalCredentialGetRequest.OpenId4Vp.SignedDataElement
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.DeviceRequest
import at.asitplus.iso.DeviceResponse
import at.asitplus.iso.DocRequestInfo
import at.asitplus.iso.EncryptionInfo
import at.asitplus.iso.EncryptionParameters
import at.asitplus.iso.ReaderAuthentication
import at.asitplus.iso.ReaderAuthenticationAll
import at.asitplus.iso.SessionTranscript
import at.asitplus.iso.serializeOrigin
import at.asitplus.iso.sha256
import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.RelyingPartyMetadata
import at.asitplus.openid.ResponseParametersFrom
import at.asitplus.openid.dcql.toIso180137AnnexCDeviceRequest
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JweEncryption
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.ECDSASigner
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.supreme.asymmetric.HPKE
import at.asitplus.wallet.lib.DefaultNonceService
import at.asitplus.wallet.lib.NonceService
import at.asitplus.wallet.lib.agent.DEFAULT_SIGNATURE_ALGORITHM
import at.asitplus.wallet.lib.agent.EphemeralEncryptionKeyService
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.NonceChallengeVerifier
import at.asitplus.wallet.lib.cbor.SignCoseDetached
import at.asitplus.wallet.lib.cbor.SignCoseDetachedFun
import at.asitplus.wallet.lib.data.CredentialPresentationRequest.DCQLRequest
import at.asitplus.wallet.lib.data.CredentialPresentationRequest.IsoDeviceRetrieval
import at.asitplus.wallet.lib.jws.DecryptJweWithEphemeralKey
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VpRequest
import at.asitplus.wallet.lib.jws.SUPPORTED_JWE_ENCRYPTION_ALGORITHMS
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.jws.SignJwtFun
import at.asitplus.wallet.lib.jws.VerifyJwsObject
import at.asitplus.wallet.lib.jws.VerifyJwsObjectFun
import at.asitplus.wallet.lib.procedures.iso.DeviceRequestAdapter
import at.asitplus.wallet.lib.utils.DefaultMapStore
import at.asitplus.wallet.lib.utils.MapStore
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.PresentationContext
import at.asitplus.wallet.lib.validation.PresentationValidationInput
import at.asitplus.wallet.lib.validation.ProtocolResponseChecks
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.firstRejection
import io.github.aakira.napier.Napier
import io.ktor.utils.io.core.*
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.decodeFromByteArray
import kotlinx.serialization.encodeToByteArray
import kotlin.jvm.JvmOverloads

/**
 * Implements a verifier for the [Digital Credentials API](https://www.w3.org/TR/digital-credentials/),
 * similar to [OpenId4VpVerifier] for OpenID4VP.
 *
 * This class creates the request for the Digital Credentials API in [createAuthnRequest]
 * (see [at.asitplus.dcapi.request.verifier.CredentialRequestOptions]), which the relying party's frontend
 * needs to pass to the browser (`navigator.credentials.get()`). The browser forwards it to the holder
 * (see [OpenId4VpHolder]), which will create the Authentication Response,
 * which will be verified here in [validateAuthnResponse].
 */
class DcApiVerifier @JvmOverloads constructor(
    /** Scheme to use for our client identifier. */
    private val clientIdScheme: ClientIdScheme,
    /** Key material to sign the authentication request with [signAuthnRequest]. */
    private val keyMaterial: KeyMaterial = EphemeralKeyWithoutCert.createBlocking(),
    /**
     * Long-lived key advertised in [metadata] so that holders can encrypt responses, but **only** for client
     * identifier schemes that do not convey client metadata in the request, i.e. where this key is distributed
     * out-of-band. This is not conformant to OpenID4VC HAIP, so leave it `null` to have every request carry its own
     * ephemeral encryption key, see [ephemeralEncryptionKeyService].
     */
    private val decryptionKeyMaterial: KeyMaterial? = null,
    /** Creates one ephemeral encryption key per authentication request (Annex C and OpenID4VP) */
    private val ephemeralEncryptionKeyService: EphemeralEncryptionKeyService = EphemeralEncryptionKeyService(),
    /** Signs authentication requests for signed DC API requests. */
    private val signAuthnRequest: SignJwtFun<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters> =
        SignJwt(keyMaterial, JwsHeaderClientIdScheme(clientIdScheme), JwsHeaderOpenId4VpRequest),
    /** Validates signed responses from holders. */
    private val verifyJwsObject: VerifyJwsObjectFun = VerifyJwsObject(),
    /** Advertised in [metadata]. */
    private val supportedAlgorithms: Set<SignatureAlgorithm> = setOf(DEFAULT_SIGNATURE_ALGORITHM),
    /** Creates and validates OpenID4VP request nonces. */
    private val nonceService: NonceService = DefaultNonceService(),
    /** Used to store issued authn requests to verify the authn response to it */
    private val stateToAuthnRequestStore: MapStore<String, AuthenticationRequestParameters> = DefaultMapStore(),
    /** Used to store issued requests to verify the response to it */
    private val stateToIsoMdocRequestStore: MapStore<String, IsoMdocRequest> = DefaultMapStore(),
    /** Algorithms supported to decrypt responses from wallets, for [metadataWithEncryption]. */
    private val supportedJweEncryptionAlgorithms: Set<JweEncryption> = SUPPORTED_JWE_ENCRYPTION_ALGORITHMS,
    /**
     * Signs `readerAuth` of ISO 18013-7 Annex C document requests, when [keyMaterial] has a certificate,
     * transporting the certificate chain of [clientIdScheme].
     */
    private val signReaderAuth: SignCoseDetachedFun<CoseHeaderMdoc, ByteArray> = SignCoseDetached(
        keyMaterial = keyMaterial,
        headerFactory = CoseHeaderMdoc,
        unprotectedHeaderIdentifier = CoseHeaderClientIdScheme(clientIdScheme),
    ),
    /**
     * Validates every presentation of a response for its report, see [AuthnResponseResult.Success.validationReport]
     * and [Iso180137AnnexCWrapper.validationReport]: configure it with the trust anchors per credential type and the
     * status list token resolver.
     */
    private val credentialValidator: CredentialValidator = CredentialValidator(),
    /**
     * The policy presentations are validated under, by default [defaultPresentationPolicy], which rejects every
     * presentation unless [credentialValidator] has trust anchors for its issuer.
     */
    private val presentationPolicy: ValidationPolicy = defaultPresentationPolicy,
) {

    /** Cipher suite to decrypt responses acc. to ISO/IEC 18013-7 Annex C */
    private val hpke = HPKE(HPKE.KEM.DHKEM_P256_HKDF_SHA256, HPKE.KDF.HKDF_SHA256, HPKE.AEAD.AES_128_GCM)

    private val nonceAwareVerifier = NonceChallengeVerifier(
        verifierId = clientIdScheme.clientId,
        nonceService = nonceService,
    )
    private val requestFactory = OpenId4VpRequestFactory(
        clientIdScheme = clientIdScheme,
        ephemeralEncryptionKeyService = ephemeralEncryptionKeyService,
        decryptionKeyMaterial = decryptionKeyMaterial,
        signAuthnRequest = signAuthnRequest,
        nonceService = nonceService,
        supportedAlgorithms = supportedAlgorithms,
        stateToAuthnRequestStore = stateToAuthnRequestStore,
        supportedJweEncryptionAlgorithms = supportedJweEncryptionAlgorithms,
    )
    private val responseProcessor = AuthnResponseProcessor(requestFactory, nonceAwareVerifier)
    private val vpTokenValidator = VpTokenValidator(
        createSessionTranscript = DcApiSessionTranscriptCalculator(),
        decryptionKeyMaterial = decryptionKeyMaterial,
        credentialValidator = credentialValidator,
        presentationPolicy = presentationPolicy,
    )
    private val responseParser = ResponseParser(
        decryptJwe = DecryptJweWithEphemeralKey(ephemeralEncryptionKeyService, decryptionKeyMaterial),
        verifyJwsObject = verifyJwsObject
    )

    /**
     * Creates the [at.asitplus.openid.RelyingPartyMetadata], without encryption, i.e. without any key to encrypt
     * responses to (see [metadataWithEncryption])
     */
    val metadata get() = requestFactory.metadata

    /**
     * Creates the [RelyingPartyMetadata], but with parameters set to request encryption of pushed authentication
     * responses, see [RelyingPartyMetadata.encryptedResponseEncValues], advertising [decryptionKeyMaterial].
     *
     * Only useful to publish out-of-band: requests carry a key specific to that request instead.
     */
    val metadataWithEncryption get() = requestFactory.metadataWithEncryption

    /**
     * Creates a new authentication request for the W3C Digital Credentials API, i.e. the object that the
     * relying party's frontend needs to pass to the browser in `navigator.credentials.get()`.
     *
     * Pass more than one [creationOptions] to offer the same request over several exchange protocols in one
     * browser call, e.g. [DcApiCreationOptions.OpenId4VpSigned] and [DcApiCreationOptions.Iso180137AnnexC].
     * Do not combine [DcApiCreationOptions.OpenId4VpSigned] and [DcApiCreationOptions.OpenId4VpUnsigned],
     * as the stored requests to validate the response would overwrite each other.
     *
     * Each offered exchange protocol gets the request it expresses, built from
     * [DcApiRequestOptions.presentationRequest] only if the protocol is offered: OpenID4VP a DCQL query, see
     * [CredentialPresentationRequestBuilder.toDCQLRequest] for a typed request; ISO/IEC 18013-7 Annex C an ISO
     * `DeviceRequest`, see [at.asitplus.wallet.lib.RequestedPresentation.toDeviceRequest] for a typed request, with
     * the purpose hints of its credential sets, and [toIso180137AnnexCDeviceRequest] for a DCQL query.
     *
     * Fails for what an offered protocol can not express:
     * - an ISO `DeviceRequest` offered over OpenID4VP;
     * - a request a `DeviceRequest` can not express offered over Annex C;
     * - [DcApiRequestOptions.transactionData] offered over Annex C, as its `DeviceRequest` carries none, so its
     * response could not authorize the transaction (OpenID4VP 1.0, 5.1);
     * - a [DcApiRequestOptions.registrationCertificate] without the encoding of an offered protocol, the JWT for
     * OpenID4VP or the CWT for Annex C.
     *
     * These checks happen before any request is created, so a request that fails them creates no nonce, key, or stored
     * request for any exchange protocol. Other failures, e.g. an invalid expected origin or a failing `readerAuth`
     * signature, occur while the requests are created, and may leave the nonce, key, or stored request of an earlier
     * exchange protocol behind.
     */
    suspend fun createAuthnRequest(
        requestOptions: DcApiRequestOptions,
        vararg creationOptions: DcApiCreationOptions,
    ): KmmResult<CredentialRequestOptions> = catching {
        require(creationOptions.isNotEmpty()) {
            "at least one creation option is required"
        }
        Napier.i("createAuthnRequest: creation_options=${creationOptions.map { it::class.simpleName }}")
        Napier.v { "createAuthnRequest: $requestOptions" }
        val annexC = DcApiCreationOptions.Iso180137AnnexC in creationOptions
        val openId4VpOptions = creationOptions.filter { it != DcApiCreationOptions.Iso180137AnnexC }
        require(!annexC || requestOptions.transactionData.isNullOrEmpty()) {
            "Transaction data can not be requested over ISO/IEC 18013-7 Annex C, which can not authorize it"
        }
        requestOptions.registrationCertificate?.let { registrationCertificate ->
            require(!annexC || registrationCertificate.cwt != null) {
                "An ISO/IEC 18013-7 Annex C request needs the CWT of the WRPRC"
            }
            require(openId4VpOptions.isEmpty() || registrationCertificate.jwt != null) {
                "An OpenID4VP request needs the JWT of the WRPRC"
            }
        }
        val deviceRequest = if (annexC) requestOptions.toDeviceRequest() else null
        val dcqlRequest = if (openId4VpOptions.isNotEmpty()) requestOptions.toDCQLRequest() else null
        // built here, as their checks may fail too
        val openId4VpRequestOptions = openId4VpOptions.associateWith {
            requestOptions.toOpenId4VpRequestOptions(
                dcqlRequest = requireNotNull(dcqlRequest),
                signed = it == DcApiCreationOptions.OpenId4VpSigned,
            )
        }
        CredentialRequestOptions.create(
            creationOptions.map { it.toGetRequest(requestOptions, openId4VpRequestOptions, deviceRequest) }
        )
    }

    /**
     * Creates a new authentication request for the W3C Digital Credentials API, see the overload taking
     * [DcApiRequestOptions], which [DcApiRequestOptions.from] converts [requestOptions] to.
     */
    @Deprecated(
        "Pass DcApiRequestOptions, which can hold a typed request too",
        ReplaceWith("createAuthnRequest(DcApiRequestOptions.from(requestOptions), *creationOptions)"),
    )
    suspend fun createAuthnRequest(
        requestOptions: OpenId4VpRequestOptions,
        vararg creationOptions: DcApiCreationOptions,
    ): KmmResult<CredentialRequestOptions> = catching {
        createAuthnRequest(DcApiRequestOptions.from(requestOptions), *creationOptions).getOrThrow()
    }

    /** The ISO `DeviceRequest` of ISO/IEC 18013-7 Annex C, see [createAuthnRequest]. */
    private fun DcApiRequestOptions.toDeviceRequest(): DeviceRequest = when (presentationRequest) {
        is DcApiPresentationRequest.Typed -> presentationRequest.presentation.toDeviceRequest()
        is DcApiPresentationRequest.Raw -> when (val request = presentationRequest.request) {
            is DCQLRequest -> request.dcqlQuery.toIso180137AnnexCDeviceRequest()
            is IsoDeviceRetrieval -> request.deviceRequest
        }
    }

    /** The DCQL query of OpenID4VP, see [createAuthnRequest]. */
    private fun DcApiRequestOptions.toDCQLRequest(): DCQLRequest = when (presentationRequest) {
        is DcApiPresentationRequest.Typed ->
            CredentialPresentationRequestBuilder(presentationRequest.presentation).toDCQLRequest()

        is DcApiPresentationRequest.Raw -> when (val request = presentationRequest.request) {
            is DCQLRequest -> request
            is IsoDeviceRetrieval -> throw IllegalArgumentException(
                "An ISO DeviceRequest can only be offered over ISO/IEC 18013-7 Annex C, not over OpenID4VP"
            )
        }
    }

    /**
     * The options of the OpenID4VP request for [dcqlRequest], which has `client_id` only if [signed], as "The
     * `client_id` parameter MUST be omitted in unsigned requests" (OpenID4VP 1.0, A.2).
     */
    private fun DcApiRequestOptions.toOpenId4VpRequestOptions(
        dcqlRequest: DCQLRequest,
        signed: Boolean,
    ) = OpenId4VpRequestOptions(
        presentationRequest = dcqlRequest,
        responseMode = responseMode,
        state = state,
        transactionData = transactionData,
        expectedOrigins = expectedOrigins,
        populateClientId = signed,
        verifierMetadataMode = verifierMetadataMode,
        registrationCertificate = registrationCertificate,
    )

    private suspend fun DcApiCreationOptions.toGetRequest(
        requestOptions: DcApiRequestOptions,
        openId4VpRequestOptions: Map<DcApiCreationOptions, OpenId4VpRequestOptions>,
        isoDeviceRequest: DeviceRequest?,
    ): DigitalCredentialGetRequest = when (this) {
        is DcApiCreationOptions.OpenId4VpUnsigned -> OpenId4VpUnsigned(
            requestFactory.createPlainAuthnRequest(openId4VpRequestOptions.getValue(this))
        )

        is DcApiCreationOptions.OpenId4VpSigned -> OpenId4VpSigned(
            SignedDataElement(
                requestFactory.createSignedRequestObject(
                    openId4VpRequestOptions.getValue(this),
                    RequestObjectSigning.DcApi,
                ).getOrThrow().raw
            )
        )

        DcApiCreationOptions.Iso180137AnnexC -> {
            // the recipient key is ephemeral for this request, and recovered in [validateIsoResponse]
            val encryptionInfo = EncryptionInfo(
                type = TYPE_DCAPI,
                encryptionParameters = EncryptionParameters(
                    nonceService.provideNonce().toByteArray(),
                    ephemeralEncryptionKeyService.createKey(requestOptions.state).publicKey.coseKey
                )
            )
            val deviceRequest = requireNotNull(isoDeviceRequest) { "The ISO DeviceRequest has not been converted" }
                .withRegistrationCertificate(requestOptions.registrationCertificate?.cwt)
                // after setting euWrprc, as the signatures cover the items request
                .withReaderAuthentication(encryptionInfo, requestOptions.expectedOrigins)
            IsoMdoc(
                IsoMdocRequest(deviceRequest = deviceRequest, encryptionInfo = encryptionInfo)
                    .also { stateToIsoMdocRequestStore.put(requestOptions.state, it) }
            )
        }
    }

    /**
     * Whether a document request for [docType] can be answered by a non-key-bound mdoc (ISO/IEC FDIS 18013-5:2026,
     * 9.2.4.9). If others for [docType] can not, [DeviceRequestAdapter.checkAcceptedDocuments] tells them apart.
     */
    private fun DeviceRequest.supportsNonKeyBound(docType: String): Boolean =
        docRequests.map { it.itemsRequest.value }
            .any { it.docType == docType && it.requestInfo?.nonKeyBoundSupported == true }

    /** Sets [euWrprc] in the request info of every document request, as it is covered by `readerAuth`. */
    private fun DeviceRequest.withRegistrationCertificate(euWrprc: ByteArray?): DeviceRequest =
        if (euWrprc == null) this else copy(
            docRequests = docRequests.map { docRequest ->
                val itemsRequest = docRequest.itemsRequest.value
                val requestInfo = (itemsRequest.requestInfo ?: DocRequestInfo()).copy(euWrprc = euWrprc)
                docRequest.copy(itemsRequest = ByteStringWrapper(itemsRequest.copy(requestInfo = requestInfo)))
            }.toTypedArray()
        )

    /**
     * Signs `readerAuth` of every document request (ISO/IEC FDIS 18013-5:2026, 11.5), bound to the DC API session
     * transcript, which the wallet calculates from [encryptionInfo] and the calling origin, i.e. the single entry of
     * [expectedOrigins]. Without a certificate in [keyMaterial] there is nothing to authenticate the reader with.
     *
     * With a `deviceRequestInfo`, e.g. use cases, signs `readerAuthAll` too, the only signature whose payload contains
     * it (ISO/IEC FDIS 18013-5:2026, 11.5.4), as a wallet would otherwise not accept the use cases as authenticated.
     * The `readerAuth` of each document request stays, for mdocs of ISO/IEC 18013-5:2021, which know no
     * `readerAuthAll`.
     */
    private suspend fun DeviceRequest.withReaderAuthentication(
        encryptionInfo: EncryptionInfo,
        expectedOrigins: List<String>?,
    ): DeviceRequest {
        if (keyMaterial.getCertificate() == null) return this
        val origin = expectedOrigins?.singleOrNull()
            ?: return this.also { Napier.w("Not signing readerAuth, requires exactly one expected origin: $expectedOrigins") }
        val serializedOrigin = origin.serializeOrigin()
            ?: throw IllegalArgumentException("Expected origin invalid: $origin")
        val sessionTranscript = createDcApiSessionTranscriptAnnexC(DCAPIInfo(encryptionInfo, serializedOrigin))
        val withReaderAuth = copy(
            docRequests = docRequests.map { docRequest ->
                docRequest.copy(
                    readerAuth = readerAuthOf(ReaderAuthentication.detachedPayload(docRequest, sessionTranscript))
                )
            }.toTypedArray()
        )
        if (deviceRequestInfo == null)
            return withReaderAuth
        return withReaderAuth.copy(
            readerAuthAll = arrayOf(readerAuthOf(ReaderAuthenticationAll.detachedPayload(this, sessionTranscript)))
        )
    }

    /** The detached signature over [payload] by [keyMaterial], see [signReaderAuth]. */
    private suspend fun readerAuthOf(payload: ByteArray) = signReaderAuth(
        type = null,
        payload = payload,
        serializer = ByteArraySerializer(),
    ).getOrThrow()

    /**
     * Validates an Authentication Response from the Wallet, where [input] is a signed or unsigned DC API response.
     *
     * The [externalId] will be used to load the corresponding [AuthenticationRequestParameters] from the store.
     *
     * For OpenID4VP, succeeds with an [AuthnResponseResult] if the response has been processed: a presentation
     * ([AuthnResponseResult.Success], valid or not) or an authorization error response of the wallet
     * ([AuthnResponseResult.Error], carrying only `error`, see OpenID4VP 1.0, A.4). Either one ends the request, so a
     * second response to it fails. Fails if the response has not been processed, i.e. it is malformed, can't be
     * correlated with a request, comes from an origin not in the `expected_origins` of a signed request, or violates
     * the protection its request requires.
     *
     * For ISO/IEC 18013-7 Annex C, succeeds with an [Iso180137AnnexCResult]: the verified documents
     * ([Iso180137AnnexCWrapper]), or the error status of the wallet's device response ([Iso180137AnnexCError]).
     */
    suspend fun validateAuthnResponse(
        input: String,
        externalId: String,
        expectedOrigin: String? = null,
    ): KmmResult<DcApiResponseResult> = catching {
        validateAuthnResponse(
            input = joseCompliantSerializer.decodeFromString<DigitalCredentialInterface>(input),
            externalId = externalId,
            expectedOrigin = expectedOrigin,
        ).getOrThrow()
    }

    /**
     * Validates an Authentication Response from the Wallet, where [input] is a signed or unsigned DC API response.
     *
     * The [externalId] will be used to load the corresponding [AuthenticationRequestParameters] from the store.
     *
     * For OpenID4VP, succeeds with an [AuthnResponseResult] if the response has been processed: a presentation
     * ([AuthnResponseResult.Success], valid or not) or an authorization error response of the wallet
     * ([AuthnResponseResult.Error], carrying only `error`, see OpenID4VP 1.0, A.4). Either one ends the request, so a
     * second response to it fails. Fails if the response has not been processed, i.e. it is malformed, can't be
     * correlated with a request, comes from an origin not in the `expected_origins` of a signed request, or violates
     * the protection its request requires.
     *
     * For ISO/IEC 18013-7 Annex C, succeeds with an [Iso180137AnnexCResult]: the verified documents
     * ([Iso180137AnnexCWrapper]), or the error status of the wallet's device response ([Iso180137AnnexCError]).
     */
    suspend fun validateAuthnResponse(
        input: DigitalCredentialInterface,
        externalId: String,
        expectedOrigin: String? = null,
    ): KmmResult<DcApiResponseResult> = catching {
        Napier.i(
            "validateAuthnResponse: ${input::class.simpleName}, external_id=$externalId, " +
                    "expected_origin=$expectedOrigin"
        )
        Napier.v { "validateAuthnResponse: $input" }
        when (input) {
            is IsoMdocResponse -> validateIsoResponse(
                receivedData = input.data,
                externalId = externalId,
                expectedOrigin = requireNotNull(expectedOrigin) {
                    "expectedOrigin is required for ISO mdoc responses"
                },
            ).getOrThrow()

            else -> validateAuthnResponse(
                input = responseParser.parseAuthnResponse(input as OpenId4VpResponse),
                externalId = externalId,
                expectedOrigin = requireNotNull(expectedOrigin) {
                    "expectedOrigin is required for OpenID4VP responses"
                },
            ).getOrThrow()
        }
    }

    /**
     * Validates an Authentication Response from the Wallet,
     * in case it has been parsed into [ResponseParametersFrom] with [ResponseParser].
     *
     * The [externalId] will be used to load the corresponding [AuthenticationRequestParameters] from the store,
     * in case a `state` parameter was not available in the request (e.g., when using DCAPI).
     */
    internal suspend fun validateAuthnResponse(
        input: ResponseParametersFrom,
        externalId: String,
        expectedOrigin: String,
    ): KmmResult<AuthnResponseResult> = catching {
        with(responseProcessor.consume(input, externalId)) {
            // the request has been consumed, so a response over the wrong transport or origin ends it, too
            validateTransport(request, input, expectedOrigin)
            error?.let {
                Napier.i("validateAuthnResponse: error=${it.error}")
                Napier.v { "validateAuthnResponse: $it for $request" }
                AuthnResponseResult.Error(it, request)
            } ?: vpTokenValidator.validateVpToken(
                authnRequest = request,
                responseParameters = input,
                origin = expectedOrigin,
                // validateTransport rejects a signed request from an origin not in its expected_origins
                expectedOrigin = if (input.clientIdRequired) CheckOutcome.Passed else CheckOutcome.NotApplicable,
                session = session,
            ).let {
                Napier.i("validateAuthnResponse: decision=${it.report.decision}")
                Napier.v(it.report.firstRejection()) { "validateAuthnResponse: ${it.report}" }
                AuthnResponseResult.Success(
                    request = request,
                    validationReport = it.report,
                    presentationValidations = it.presentationValidations,
                )
            }
        }
    }

    internal suspend fun validateIsoResponse(
        receivedData: DCAPIResponse,
        externalId: String,
        expectedOrigin: String
    ): KmmResult<Iso180137AnnexCResult> = catching {
        val isoMdocRequest = stateToIsoMdocRequestStore.remove(externalId)
            ?: throw IllegalStateException("Can't load request for response to $externalId")
        val decryptionKey = ephemeralEncryptionKeyService.consumeKey(externalId)?.getUnderLyingSigner() as? ECDSASigner
            ?: throw IllegalStateException("Can't load ephemeral decryption key for response to $externalId")
        val serializedOrigin = expectedOrigin.serializeOrigin()
            ?: throw IllegalStateException("Expected origin invalid")
        val encryptedResponseData = receivedData.response.encryptedResponseData
        val sessionTranscript = createDcApiSessionTranscriptAnnexC(
            DCAPIInfo(
                encryptionInfo = isoMdocRequest.encryptionInfo,
                serializedOrigin = serializedOrigin,
            )
        )
        val encodedSessionTranscript = coseCompliantSerializer.encodeToByteArray(sessionTranscript)
        val encodedDeviceResponse = hpke.OpenBase(
            enc = encryptedResponseData.enc,
            skR = decryptionKey,
            info = encodedSessionTranscript,
            aad = byteArrayOf(),
            ct = encryptedResponseData.cipherText,
        )
        val deviceResponse = coseCompliantSerializer.decodeFromByteArray<DeviceResponse>(encodedDeviceResponse)
        if (deviceResponse.status != DEVICE_RESPONSE_STATUS_OK) {
            // ISO/IEC FDIS 18013-5:2026, 9.3.7: "If the mdoc returns a status code different than 0, it shall not return
            // any documents"; the request has been consumed above, so the error ends it like a presentation
            with(deviceResponse) {
                require(
                    listOf(documents, zkDocuments, encryptedDocuments, otherDocuments).all { it.isNullOrEmpty() }
                ) {
                    "Device response with status $status must not contain documents"
                }
            }
            Napier.i("validateIsoResponse: status=${deviceResponse.status}")
            Napier.v { "validateIsoResponse: $deviceResponse" }
            return@catching Iso180137AnnexCError(deviceResponse.status)
        }

        // a document of a type we never asked for must not be mistaken for the requested one
        val requestedDocTypes = isoMdocRequest.deviceRequest.docRequests
            .map { it.itemsRequest.value.docType }.toSet()
        deviceResponse.documents.orEmpty().forEach { document ->
            require(document.docType in requestedDocTypes) {
                "Response contains docType '${document.docType}', but requested were $requestedDocTypes"
            }
        }

        val context = PresentationContext(
            // Not checked for mdoc documents: the session transcript binds them to the request and the origin
            challenge = isoMdocRequest.encryptionInfo.encryptionParameters.nonce?.encodeToString(Base64UrlStrict) ?: "",
            audience = "origin:$expectedOrigin",
            sessionTranscript = sessionTranscript,
        )
        val presentationValidations = deviceResponse.documents.orEmpty().map { document ->
            credentialValidator.validate(
                input = PresentationValidationInput.MdocDocument(document),
                context = context.copy(
                    requireHolderBinding = !isoMdocRequest.deviceRequest.supportsNonKeyBound(document.docType)
                ),
                policy = presentationPolicy,
            )
        }
        Napier.i("validateIsoResponse: decisions=${presentationValidations.map { it.report.decision }}")
        Napier.v { "validateIsoResponse: ${presentationValidations.map { it.report }}" }
        Iso180137AnnexCWrapper(
            presentationValidations = presentationValidations,
            validationReport = credentialValidator.reportResponse(
                checks = ProtocolResponseChecks(
                    parsing = CheckOutcome.Passed,
                    // HPKE with the session transcript as info, which contains the origin
                    // (ISO/IEC DTS 18013-7, C.4, C.5)
                    encryption = CheckOutcome.Passed,
                    expectedOrigin = CheckOutcome.Passed,
                    requestState = CheckOutcome.Passed,
                    submissionRequirements = DeviceRequestAdapter(isoMdocRequest.deviceRequest)
                        .checkAcceptedDocuments(
                            presentationValidations.mapNotNull {
                                it.presentation as? ValidatedPresentation.MdocDocument
                            }
                        ),
                ),
                presentations = presentationValidations.map { it.report },
            ),
        )
    }

    /**
     * Enforces this verifier's transport: the Digital Credentials API, and for signed requests, a calling origin
     * listed in the request's `expected_origins`.
     */
    @Throws(IllegalArgumentException::class)
    private fun validateTransport(
        authnRequest: AuthenticationRequestParameters,
        responseParameters: ResponseParametersFrom,
        expectedOrigin: String,
    ) {
        val originalResponseParameters = responseParameters.originalResponseParameters
        require(originalResponseParameters is ResponseParametersFrom.DcApi) {
            "Unsupported response parameters: $originalResponseParameters"
        }
        if (originalResponseParameters.clientIdRequired) {
            // is signed request
            require(authnRequest.verifyExpectedOrigin(expectedOrigin)) {
                "expected origin '$expectedOrigin' does not match expected_origins"
            }
        }
    }

    suspend fun createDcApiSessionTranscriptAnnexC(
        toBeHashed: SessionTranscriptContentHashable,
    ): SessionTranscript = SessionTranscript.DcApi(
        DCAPIHandover(
            type = TYPE_DCAPI,
            hash = coseCompliantSerializer.encodeToByteArray(
                toBeHashed as? DCAPIInfo ?: throw IllegalStateException("Expected DCAPIInfo")
            ).sha256(),
        )
    )
}

/** ISO/IEC FDIS 18013-5:2026, 9.3.7: normal processing, the only status of a device response that carries documents. */
private const val DEVICE_RESPONSE_STATUS_OK = 0U
