package at.asitplus.wallet.lib.openid

import at.asitplus.dcapi.DCAPIHandover
import at.asitplus.dcapi.DigitalCredentialInterface
import at.asitplus.dcapi.OpenId4VpResponseMultiSigned
import at.asitplus.dcapi.OpenId4VpResponseSigned
import at.asitplus.dcapi.OpenId4VpResponseUnsigned
import at.asitplus.dcapi.request.verifier.CredentialRequestOptions
import at.asitplus.dcapi.request.verifier.DigitalCredentialGetRequest
import at.asitplus.iso.SingleItemsRequest
import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.AuthenticationResponseParameters
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.RequestParametersFrom
import at.asitplus.signum.indispensable.josef.JweAlgorithm
import at.asitplus.signum.indispensable.josef.JweEncryption
import at.asitplus.signum.indispensable.josef.JweHeader
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsTyped
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.toFlattened
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.signum.indispensable.sign.InvalidSignature
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.RequestedCredentialSet
import at.asitplus.wallet.lib.RequestedPresentation
import at.asitplus.wallet.lib.agent.DCQLMatchingResult
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.IsoDeviceRetrievalMatchingResult
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.SubjectCredentialStore.StoreEntry
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.extensions.getEncryptionTargetKey
import at.asitplus.wallet.lib.jws.EncryptJwe
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderJwk
import at.asitplus.wallet.lib.jws.JwsHeaderNone
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VpRequest
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.oidvci.OAuth2Error
import at.asitplus.wallet.lib.oidvci.OAuth2Exception
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreIsoMdoc
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreSdJwt
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.PresentationChecks
import at.asitplus.wallet.lib.validation.ProtocolResponseChecks
import com.benasher44.uuid.uuid4
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking

val OpenId4VpDcApiProtocolTest by matrixSuite {

    val callingOrigin = "https://example.com"
    val androidCallingOrigin = "android:apk-key-hash:AbCdEf"
    val callingPackageName = "com.example.app"

    val dcqlRequest = CredentialPresentationRequestBuilder(
        RequestedCredential.SdJwt(AtomicAttribute2023),
    ).toDCQLRequest()

    val isoMdocDcqlRequest = CredentialPresentationRequestBuilder(
        RequestedCredential.Mdoc(
            AtomicAttribute2023,
            MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
        ),
    ).toDCQLRequest()

    // The credential as SD-JWT, or else as ISO mdoc, which the holder both stores
    val sdJwtOrIsoMdocDcqlRequest = CredentialPresentationRequestBuilder(
        RequestedPresentation(
            RequestedCredentialSet.oneOf(
                setOf(RequestedCredential.SdJwt(AtomicAttribute2023)),
                setOf(
                    RequestedCredential.Mdoc(
                        AtomicAttribute2023,
                        MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
                    )
                ),
            )
        )
    ).toDCQLRequest()

    HolderKeyType.entries.asData(nameFn = { "$it" }) - { holderKeyType ->

        fixture {
            runBlocking {
                val holderKeyMaterial: KeyMaterial = holderKeyType.create()
                val issuerAgent = IssuerAgent(
                    keyMaterial = EphemeralKeyWithSelfSignedCert(),
                    identifier = "https://issuer.example.com/".toUri(),
                    randomSource = RandomSource.Default,
                )
                val holderAgent = HolderAgent(
                    holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial),
                ).also { agent ->
                    issueAndStoreSdJwt(agent, holderKeyMaterial)
                    issueAndStoreIsoMdoc(agent, holderKeyMaterial)
                }
                val storedCredentials = holderAgent.getCredentials().shouldNotBeNull()
                val allCredentialIds = storedCredentials.map { it.calcDcApiId() }
                val storedMdocId = storedCredentials.filterIsInstance<StoreEntry.Iso>().single().calcDcApiId()
                val verifierKey = EphemeralKeyWithoutCert()
                object {
                    /** The credentials the system selected through the DC API: all stored ones. */
                    val storedCredentialIds = allCredentialIds

                    /** The identifier of the stored mdoc, stored after the SD-JWT. */
                    val mdocCredentialId = storedMdocId
                    val allowedOriginSchemes = OpenId4VpHolder.DEFAULT_ALLOWED_DC_API_ORIGIN_SCHEMES.toMutableSet()
                    val holderOid4vp: OpenId4VpHolder = OpenId4VpHolder(
                        holder = holderAgent,
                        randomSource = RandomSource.Default,
                        allowedDcApiOriginSchemes = { allowedOriginSchemes },
                    )
                    val dcApiHolder = DcApiHolder(
                        holder = holderAgent,
                        openId4VpHolder = holderOid4vp,
                    )
                    val dcApiVerifier = DcApiVerifier(
                        keyMaterial = verifierKey,
                        clientIdScheme = ClientIdScheme.PreRegistered(
                            clientId = "dc-api-rp-${uuid4()}",
                            redirectUri = "https://example.com/callback",
                        ),
                        supportedAlgorithms = holderKeyType.acceptedAlgorithms,
                        presentationPolicy = testPresentationPolicy,
                    )

                    /**
                     * Lets the holder answer [authnRequest] from [origin], as the browser would, so that its device
                     * signature covers the session transcript both sides derive from nonce and origin.
                     */
                    suspend fun responseFor(
                        authnRequest: AuthenticationRequestParameters,
                        origin: String,
                    ): OpenId4VpResponseUnsigned = RequestParametersFrom.OpenId4VpDcApiUnsigned(
                        parameters = authnRequest,
                        jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                        credentialIds = storedCredentialIds,
                        callingPackageName = callingPackageName,
                        callingOrigin = origin,
                    ).let { request ->
                        holderOid4vp.startAuthorizationResponsePreparation(request).getOrThrow()
                            .let { holderOid4vp.finalizeAuthorizationResponse(it).getOrThrow() }
                            .shouldBeInstanceOf<AuthenticationResponseResult.DcApi>()
                            .params.shouldBeInstanceOf<OpenId4VpResponseUnsigned>()
                    }

                    /** Extracts the unsigned authn request from the browser-facing [CredentialRequestOptions]. */
                    suspend fun createUnsignedAuthnRequest(
                        reqOptions: DcApiRequestOptions,
                    ): AuthenticationRequestParameters = dcApiVerifier
                        .createAuthnRequest(reqOptions, DcApiCreationOptions.OpenId4VpUnsigned).getOrThrow()
                        .singleRequest<DigitalCredentialGetRequest.OpenId4VpUnsigned>()
                        .data

                    /** Extracts the signed authn request from the browser-facing [CredentialRequestOptions]. */
                    suspend fun createSignedAuthnRequest(
                        reqOptions: DcApiRequestOptions,
                    ): JwsCompact<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters> = dcApiVerifier
                        .createAuthnRequest(reqOptions, DcApiCreationOptions.OpenId4VpSigned).getOrThrow()
                        .singleRequest<DigitalCredentialGetRequest.OpenId4VpSigned>()
                        .data.request
                        .typed<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>()

                    suspend fun preparationStateFor(
                        presentationRequest: CredentialPresentationRequest?,
                    ): AuthorizationResponsePreparationState {
                        val authnRequest = createUnsignedAuthnRequest(
                            DcApiRequestOptions(
                                presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                                responseMode = OpenIdConstants.ResponseMode.DcApi,
                                expectedOrigins = listOf(callingOrigin),
                            )
                        )
                        return holderOid4vp.startAuthorizationResponsePreparation(
                            RequestParametersFrom.OpenId4VpDcApiUnsigned(
                                parameters = authnRequest,
                                jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                                credentialIds = storedCredentialIds,
                                callingPackageName = callingPackageName,
                                callingOrigin = callingOrigin,
                            )
                        ).getOrThrow().copy(credentialPresentationRequest = presentationRequest)
                    }
                }
            }
        } - {

            test("createAuthnRequest rejects encrypted response mode when metadata conveys no encryption key") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApiJwt,
                    expectedOrigins = listOf(callingOrigin),
                )
                // fixture verifier uses ClientIdScheme.PreRegistered, for which no client metadata is populated
                f.dcApiVerifier.createAuthnRequest(reqOptions, DcApiCreationOptions.OpenId4VpUnsigned)
                    .isFailure shouldBe true
                f.dcApiVerifier.createAuthnRequest(reqOptions, DcApiCreationOptions.OpenId4VpSigned)
                    .isFailure shouldBe true
            }

            test("createAuthnRequest with encrypted response mode conveys encryption key in metadata") {
                val verifierKeyMaterial = EphemeralKeyWithSelfSignedCert()
                val dcApiVerifier = DcApiVerifier(
                    keyMaterial = verifierKeyMaterial,
                    supportedAlgorithms = holderKeyType.acceptedAlgorithms,
                    clientIdScheme = ClientIdScheme.CertificateHash(
                        chain = listOf(verifierKeyMaterial.getCertificate()!!),
                        redirectUri = "https://example.com/callback",
                    ),
                    presentationPolicy = testPresentationPolicy,
                )
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApiJwt,
                    expectedOrigins = listOf(callingOrigin),
                )

                val authnRequest = dcApiVerifier.createAuthnRequest(reqOptions, DcApiCreationOptions.OpenId4VpUnsigned)
                    .getOrThrow().singleRequest<DigitalCredentialGetRequest.OpenId4VpUnsigned>()
                    .data

                authnRequest.clientMetadata.shouldNotBeNull().jsonWebKeySet.shouldNotBeNull().keys.shouldBeSingleton()
            }

            test("DC API Annex C: createAuthnRequest renders the DCQL query as ISO device request") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(
                        CredentialPresentationRequestBuilder(
                            RequestedCredential.Mdoc(
                                AtomicAttribute2023,
                                MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
                            ),
                        ).toDCQLRequest()
                    ),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )

                f.dcApiVerifier.createAuthnRequest(reqOptions, DcApiCreationOptions.Iso180137AnnexC)
                    .getOrThrow().singleRequest<DigitalCredentialGetRequest.IsoMdoc>()
                    .data.apply {
                        encryptionInfo.type shouldBe DCAPIHandover.TYPE_DCAPI
                        encryptionInfo.encryptionParameters.nonce.shouldNotBeNull()
                        deviceRequest.docRequests.single().itemsRequest.value.apply {
                            docType shouldBe AtomicAttribute2023.isoDocType
                            namespaces[AtomicAttribute2023.isoNamespace]!!.entries.single() shouldBe
                                    SingleItemsRequest(CLAIM_GIVEN_NAME, false)

                        }
                    }
            }


            test("DC API Annex C: createAuthnRequest renders the Device Retrieval request as ISO device request") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(
                        CredentialPresentationRequestBuilder(
                            RequestedCredential.Mdoc(
                                AtomicAttribute2023,
                                MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
                            ),
                        ).toIsoDeviceRetrievalRequest()
                    ),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )

                f.dcApiVerifier.createAuthnRequest(reqOptions, DcApiCreationOptions.Iso180137AnnexC)
                    .getOrThrow().singleRequest<DigitalCredentialGetRequest.IsoMdoc>()
                    .data.apply {
                        encryptionInfo.type shouldBe DCAPIHandover.TYPE_DCAPI
                        encryptionInfo.encryptionParameters.nonce.shouldNotBeNull()
                        deviceRequest.docRequests.single().itemsRequest.value.apply {
                            docType shouldBe AtomicAttribute2023.isoDocType
                            namespaces[AtomicAttribute2023.isoNamespace]!!.entries.single() shouldBe
                                    SingleItemsRequest(CLAIM_GIVEN_NAME, false)
                            encryptionInfo.type shouldBe DCAPIHandover.TYPE_DCAPI
                            encryptionInfo.encryptionParameters.nonce.shouldNotBeNull()
                        }
                    }
            }

            test("getMatchingCredentials matches ISO Device Retrieval requests") { f ->
                val request = CredentialPresentationRequestBuilder(
                    RequestedCredential.Mdoc(
                        AtomicAttribute2023,
                        MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
                    ),
                ).toIsoDeviceRetrievalRequest()

                f.holderOid4vp.getMatchingCredentials(f.preparationStateFor(request)).getOrThrow()
                    .shouldBeInstanceOf<IsoDeviceRetrievalMatchingResult<*>>()
                    .matchingResult.docRequestMatches.values.shouldBeSingleton().single().shouldBeSingleton()
            }

            test("getMatchingCredentials rejects requests without a credential presentation") { f ->
                f.holderOid4vp.getMatchingCredentials(f.preparationStateFor(null))
                    .exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "presentation request"
            }

            test("createAuthnRequest combines several exchange protocols in one browser call") { f ->
                val isoDcqlRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.Mdoc(
                        AtomicAttribute2023,
                        MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
                    ),
                ).toDCQLRequest()

                f.dcApiVerifier.createAuthnRequest(
                    requestOptions = DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(isoDcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                    ),
                    DcApiCreationOptions.OpenId4VpUnsigned,
                    DcApiCreationOptions.Iso180137AnnexC,
                ).getOrThrow().digital.requests
                    .shouldHaveSize(2).shouldHaveSize(2).apply {
                        first().shouldBeInstanceOf<DigitalCredentialGetRequest.OpenId4VpUnsigned>()
                            .data.dcqlQuery shouldBe isoDcqlRequest.dcqlQuery
                        last().shouldBeInstanceOf<DigitalCredentialGetRequest.IsoMdoc>()
                            .data.deviceRequest.docRequests.single().itemsRequest.value.docType shouldBe
                                AtomicAttribute2023.isoDocType
                    }
            }

            test("createAuthnRequest rejects empty creation options") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                f.dcApiVerifier.createAuthnRequest(reqOptions).isFailure shouldBe true
            }

            test("DC API Annex C: createAuthnRequest rejects non-mdoc DCQL queries") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest), // SD-JWT credential query
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                f.dcApiVerifier.createAuthnRequest(reqOptions, DcApiCreationOptions.Iso180137AnnexC)
                    .isFailure shouldBe true
            }

            test(
                "DC API unsigned: parsed as DcApiUnsigned, validates and responds with OpenId4VpResponseUnsigned"
            ) { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                val authnRequest = f.createUnsignedAuthnRequest(reqOptions)
                // client_id MUST be omitted in unsigned requests, per OpenID4VP 1.0 Appendix A.3.1
                authnRequest.clientId.shouldBeNull()

                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiUnsigned(
                    parameters = authnRequest,
                    jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = callingOrigin,
                )

                val preparationState = f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).getOrThrow()
                    .apply {
                        request.shouldBeInstanceOf<RequestParametersFrom.OpenId4VpDcApiUnsigned>()
                            .callingOrigin shouldBe callingOrigin
                    }

                f.holderOid4vp.finalizeAuthorizationResponse(preparationState).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.DcApi>()
                    .params.shouldBeInstanceOf<OpenId4VpResponseUnsigned>()
            }

            test("DC API holder dispatches and finalizes OpenID4VP requests") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                val authnRequest = f.createUnsignedAuthnRequest(reqOptions)
                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiUnsigned(
                    parameters = authnRequest,
                    jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = callingOrigin,
                )

                val state = f.dcApiHolder.startAuthorizationResponsePreparation(dcApiRequest)
                    .getOrThrow()
                    .shouldBeInstanceOf<DcApiPreparationState.OpenId4Vp>()
                val response = f.dcApiHolder.finalizeAuthorizationResponse(state)
                    .getOrThrow()

                response.shouldBeInstanceOf<OpenId4VpResponseUnsigned>()
            }

            test("DC API holder matches only the credentials the platform selected") { f ->
                val authnRequest = f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(isoMdocDcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                    )
                )
                val state = f.dcApiHolder.startAuthorizationResponsePreparation(
                    RequestParametersFrom.OpenId4VpDcApiUnsigned(
                        parameters = authnRequest,
                        jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                        credentialIds = listOf(f.mdocCredentialId),
                        callingPackageName = callingPackageName,
                        callingOrigin = callingOrigin,
                    )
                ).getOrThrow()

                val result = f.dcApiHolder.getMatchingCredentials(state).getOrThrow()

                // the mdoc is the second stored credential, but the first and only one left after filtering
                result.shouldBeInstanceOf<DCQLMatchingResult<StoreEntry>>().matchingResult.apply {
                    credentials.shouldBeSingleton().single().shouldBeInstanceOf<StoreEntry.Iso>()
                    credentialQueryMatches.values.flatten().map { it.credential } shouldBe credentials
                }
            }

            test("DC API holder presents by default only the credentials the platform selected") { f ->
                // the request asks for the stored SD-JWT, but the platform selected the stored mdoc only,
                // so "the Wallet did not have the requested Credentials" (OpenID4VP 1.0, 8.5)
                val transactionId = uuid4().toString()
                val authnRequest = f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    )
                )
                val state = f.dcApiHolder.startAuthorizationResponsePreparation(
                    RequestParametersFrom.OpenId4VpDcApiUnsigned(
                        parameters = authnRequest,
                        jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                        credentialIds = listOf(f.mdocCredentialId),
                        callingPackageName = callingPackageName,
                        callingOrigin = callingOrigin,
                    )
                ).getOrThrow()

                val response = f.dcApiHolder.finalizeAuthorizationResponse(state).getOrThrow()

                f.dcApiVerifier.validateAuthnResponse(response, transactionId, callingOrigin).getOrThrow()
                    .shouldBeInstanceOf<AuthnResponseResult.Error>().error shouldBe OAuth2Error(error = "access_denied")
            }

            test("DC API holder presents by default the option the credential the platform selected satisfies") { f ->
                // the default submission takes the first satisfiable option, the SD-JWT, without the platform's
                // selection
                val transactionId = uuid4().toString()
                val authnRequest = f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(sdJwtOrIsoMdocDcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    )
                )
                val state = f.dcApiHolder.startAuthorizationResponsePreparation(
                    RequestParametersFrom.OpenId4VpDcApiUnsigned(
                        parameters = authnRequest,
                        jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                        credentialIds = listOf(f.mdocCredentialId),
                        callingPackageName = callingPackageName,
                        callingOrigin = callingOrigin,
                    )
                ).getOrThrow()

                val response = f.dcApiHolder.finalizeAuthorizationResponse(state).getOrThrow()

                f.dcApiVerifier.validateAuthnResponse(response, transactionId, callingOrigin).getOrThrow()
                    .shouldBeInstanceOf<AuthnResponseResult.Success>()
                    .singleAcceptedPresentation().issuerSignedItems
                    .firstOrNull { it.elementIdentifier == CLAIM_GIVEN_NAME }
                    .shouldNotBeNull().elementValue.text() shouldBe "Susanne"
            }

            test("DC API unsigned: a request without matching credentials is answered with access_denied") { f ->
                // OpenID4VP 1.0, 8.5: "The Wallet did not have the requested Credentials to satisfy the Authorization
                // Request"
                val transactionId = uuid4().toString()
                val authnRequest = f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    )
                )
                val holderWithoutCredentials = OpenId4VpHolder(
                    holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(EphemeralKeyWithoutCert())),
                    randomSource = RandomSource.Default,
                )
                val preparationState = holderWithoutCredentials.startAuthorizationResponsePreparation(
                    RequestParametersFrom.OpenId4VpDcApiUnsigned(
                        parameters = authnRequest,
                        jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                        credentialIds = listOf(),
                        callingPackageName = callingPackageName,
                        callingOrigin = callingOrigin,
                    )
                ).getOrThrow()

                val response = holderWithoutCredentials.finalizeAuthorizationResponse(preparationState).getOrThrow()

                response.shouldBeInstanceOf<AuthenticationResponseResult.DcApi>().params
                    .shouldBeInstanceOf<DigitalCredentialInterface>()
                    .let { f.dcApiVerifier.validateAuthnResponse(it, transactionId, callingOrigin).getOrThrow() }
                    .shouldBeInstanceOf<AuthnResponseResult.Error>().error shouldBe OAuth2Error(error = "access_denied")
            }

            test("DC API unsigned: SD-JWT response validates with origin audience") { f ->
                val rpOrigin = "https://wallet-rp.a-sit.plus"
                val transactionId = uuid4().toString()
                val authnRequest = f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(rpOrigin),
                        state = transactionId,
                    )
                )

                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiUnsigned(
                    parameters = authnRequest,
                    jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = rpOrigin,
                )

                val response = f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).getOrThrow()
                    .let { f.holderOid4vp.finalizeAuthorizationResponse(it).getOrThrow() }
                    .shouldBeInstanceOf<AuthenticationResponseResult.DcApi>()
                    .params.shouldBeInstanceOf<OpenId4VpResponseUnsigned>()

                val result = f.dcApiVerifier.validateAuthnResponse(response, transactionId, rpOrigin).getOrThrow()
                    .shouldBeInstanceOf<AuthnResponseResult.Success>()
                result.singleAcceptedPresentation()
                result.validationReport.apply {
                    // an unsigned request has no expected_origins, the audience binds the presentation to the origin
                    checks.shouldBeInstanceOf<ProtocolResponseChecks>()
                        .expectedOrigin shouldBe CheckOutcome.NotApplicable
                    children.single().checks.shouldBeInstanceOf<PresentationChecks>()
                        .audience shouldBe CheckOutcome.Passed
                }
            }

            test("DC API unsigned: mdoc response validates against the DC API session transcript") { f ->
                val transactionId = uuid4().toString()
                val authnRequest = f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(isoMdocDcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    )
                )

                val response = f.responseFor(authnRequest, callingOrigin)

                f.dcApiVerifier.validateAuthnResponse(response, transactionId, callingOrigin).getOrThrow()
                    .shouldBeInstanceOf<AuthnResponseResult>()
                    .singleAcceptedPresentation().issuerSignedItems
                    .firstOrNull { it.elementIdentifier == CLAIM_GIVEN_NAME }
                    .shouldNotBeNull().elementValue.text() shouldBe "Susanne"
            }

            test("DC API unsigned: mdoc device signature is bound to the calling origin") { f ->
                val transactionId = uuid4().toString()
                val authnRequest = f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(isoMdocDcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    )
                )

                val response = f.responseFor(authnRequest, callingOrigin)

                // the origin is hashed into the session transcript, so claiming another one does not verify
                val result = f.dcApiVerifier.validateAuthnResponse(response, transactionId, "https://evil.example.com")
                    .getOrThrow().shouldBeInstanceOf<AuthnResponseResult.Success>()
                result.presentationValidations.values.single().single().presentation.shouldBeNull()
                result.validationReport.children.single().checks
                    .shouldBeInstanceOf<PresentationChecks>().signature.shouldBeInstanceOf<CheckOutcome.Failed>()
                    .throwable.shouldBeInstanceOf<InvalidSignature>()
            }

            test("DC API unsigned: mdoc device signature is bound to the nonce of its own request") { f ->
                val answeredId = uuid4().toString()
                val answeredRequest = f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(isoMdocDcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = answeredId,
                    )
                )
                val otherId = uuid4().toString()
                f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(isoMdocDcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = otherId,
                    )
                )

                val response = f.responseFor(answeredRequest, callingOrigin)

                // the nonce is hashed into the session transcript, so this response does not answer the other request,
                // even though origin, client and credential are the same
                val result = f.dcApiVerifier.validateAuthnResponse(response, otherId, callingOrigin).getOrThrow()
                    .shouldBeInstanceOf<AuthnResponseResult.Success>()
                result.presentationValidations.values.single().single().presentation.shouldBeNull()
                result.validationReport.children.single().checks
                    .shouldBeInstanceOf<PresentationChecks>().signature.shouldBeInstanceOf<CheckOutcome.Failed>()
                    .throwable.shouldBeInstanceOf<InvalidSignature>()
            }

            test("DC API unsigned: encrypted mdoc response validates, binding the recipient key") { f ->
                // the fixture verifier uses ClientIdScheme.PreRegistered, which populates no client metadata,
                // so encryption needs a scheme that conveys the encryption key in the request
                val verifierKeyMaterial = EphemeralKeyWithSelfSignedCert()
                val dcApiVerifier = DcApiVerifier(
                    keyMaterial = verifierKeyMaterial,
                    supportedAlgorithms = holderKeyType.acceptedAlgorithms,
                    clientIdScheme = ClientIdScheme.CertificateHash(
                        chain = listOf(verifierKeyMaterial.getCertificate()!!),
                        redirectUri = "https://example.com/callback",
                    ),
                    presentationPolicy = testPresentationPolicy,
                )
                val transactionId = uuid4().toString()
                val authnRequest = dcApiVerifier.createAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(isoMdocDcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApiJwt,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    ),
                    DcApiCreationOptions.OpenId4VpUnsigned,
                ).getOrThrow().singleRequest<DigitalCredentialGetRequest.OpenId4VpUnsigned>().data

                val response = f.responseFor(authnRequest, callingOrigin)

                // an encrypted response hashes the verifier's encryption key into the session transcript as well
                response.data.response.shouldNotBeNull().count { it == '.' } shouldBe 4

                dcApiVerifier.validateAuthnResponse(response, transactionId, callingOrigin).getOrThrow()
                    .shouldBeInstanceOf<AuthnResponseResult>()
                    .singleAcceptedPresentation().issuerSignedItems
                    .firstOrNull { it.elementIdentifier == CLAIM_GIVEN_NAME }
                    .shouldNotBeNull().elementValue.text() shouldBe "Susanne"
            }

            test("DC API unsigned: an error response without state is processed via externalId (A.4)") { f ->
                val transactionId = uuid4().toString()
                val authnRequest = f.createUnsignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    )
                )
                val response = """{"protocol":"openid4vp-v1-unsigned","data":{"error":"access_denied"}}"""

                f.dcApiVerifier.validateAuthnResponse(response, transactionId, callingOrigin).getOrThrow() shouldBe
                        AuthnResponseResult.Error(OAuth2Error(error = "access_denied"), authnRequest)

                // the error has ended the request
                f.dcApiVerifier.validateAuthnResponse(response, transactionId, callingOrigin).isFailure shouldBe true
            }

            test("DC API unsigned: a plaintext error response for dc_api.jwt is processed (A.4)") { f ->
                // the fixture verifier uses ClientIdScheme.PreRegistered, which populates no client metadata,
                // so encryption needs a scheme that conveys the encryption key in the request
                val verifierKeyMaterial = EphemeralKeyWithSelfSignedCert()
                val dcApiVerifier = DcApiVerifier(
                    keyMaterial = verifierKeyMaterial,
                    supportedAlgorithms = holderKeyType.acceptedAlgorithms,
                    clientIdScheme = ClientIdScheme.CertificateHash(
                        chain = listOf(verifierKeyMaterial.getCertificate()!!),
                        redirectUri = "https://example.com/callback",
                    ),
                    presentationPolicy = testPresentationPolicy,
                )
                val transactionId = uuid4().toString()
                dcApiVerifier.createAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApiJwt,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    ),
                    DcApiCreationOptions.OpenId4VpUnsigned,
                ).getOrThrow()
                val response = """{"protocol":"openid4vp-v1-unsigned","data":{"error":"access_denied"}}"""

                dcApiVerifier.validateAuthnResponse(response, transactionId, callingOrigin).getOrThrow()
                    .shouldBeInstanceOf<AuthnResponseResult.Error>().error shouldBe OAuth2Error(error = "access_denied")
            }

            test("DC API unsigned: an encrypted error response for dc_api.jwt needs the kid of the request's key") {
                // OpenID4VP 1.0, 5.1: every key in `jwks` has a `kid`, which 8.3 requires in the header of the JWE
                val verifierKeyMaterial = EphemeralKeyWithSelfSignedCert()
                val dcApiVerifier = DcApiVerifier(
                    keyMaterial = verifierKeyMaterial,
                    supportedAlgorithms = holderKeyType.acceptedAlgorithms,
                    clientIdScheme = ClientIdScheme.CertificateHash(
                        chain = listOf(verifierKeyMaterial.getCertificate()!!),
                        redirectUri = "https://example.com/callback",
                    ),
                    presentationPolicy = testPresentationPolicy,
                )
                val transactionId = uuid4().toString()
                val authnRequest = dcApiVerifier.createAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApiJwt,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    ),
                    DcApiCreationOptions.OpenId4VpUnsigned,
                ).getOrThrow().singleRequest<DigitalCredentialGetRequest.OpenId4VpUnsigned>().data
                val recipientKey = authnRequest.clientMetadata.shouldNotBeNull().jsonWebKeySet.shouldNotBeNull()
                    .keys.getEncryptionTargetKey().shouldNotBeNull()

                suspend fun encryptedError(keyId: String?) = EncryptJwe()(
                    header = JweHeader(
                        algorithm = JweAlgorithm.ECDH_ES,
                        encryption = JweEncryption.A128GCM,
                        keyId = keyId,
                    ),
                    payload = """{"error":"access_denied"}""",
                    recipientKey = recipientKey,
                ).getOrThrow().serialize()
                    .let { OpenId4VpResponseUnsigned(AuthenticationResponseParameters(response = it)) }

                // without `kid`, there is no key to decrypt with, so the response is not processed at all
                dcApiVerifier.validateAuthnResponse(encryptedError(null), transactionId, callingOrigin)
                    .isFailure shouldBe true

                dcApiVerifier.validateAuthnResponse(encryptedError(recipientKey.keyId), transactionId, callingOrigin)
                    .getOrThrow() shouldBe AuthnResponseResult.Error(OAuth2Error(error = "access_denied"), authnRequest)
            }

            "DC API: an error response of the holder carries error only, never encrypted (A.4)" - { f ->
                // the protocol identifier on the wire, whether the request is signed, and its response mode
                mapOf(
                    "unsigned, dc_api" to Triple("openid4vp-v1-unsigned", false, OpenIdConstants.ResponseMode.DcApi),
                    "unsigned, dc_api.jwt" to
                            Triple("openid4vp-v1-unsigned", false, OpenIdConstants.ResponseMode.DcApiJwt),
                    "signed, dc_api" to Triple("openid4vp-v1-signed", true, OpenIdConstants.ResponseMode.DcApi),
                    "signed, dc_api.jwt" to Triple("openid4vp-v1-signed", true, OpenIdConstants.ResponseMode.DcApiJwt),
                ).asData() test { (_, case) ->
                    val (protocol, signed, responseMode) = case
                    // a scheme that conveys the encryption key in the request, as required for `dc_api.jwt`
                    val verifierKeyMaterial = EphemeralKeyWithSelfSignedCert()
                    val dcApiVerifier = DcApiVerifier(
                        keyMaterial = verifierKeyMaterial,
                        supportedAlgorithms = holderKeyType.acceptedAlgorithms,
                        clientIdScheme = ClientIdScheme.CertificateHash(
                            chain = listOf(verifierKeyMaterial.getCertificate()!!),
                            redirectUri = "https://example.com/callback",
                        ),
                        presentationPolicy = testPresentationPolicy,
                    )
                    val transactionId = uuid4().toString()
                    val reqOptions = DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                        responseMode = responseMode,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    )
                    val dcApiRequest = if (signed) RequestParametersFrom.OpenId4VpDcApiSigned(
                        jwsTyped = dcApiVerifier.createAuthnRequest(reqOptions, DcApiCreationOptions.OpenId4VpSigned)
                            .getOrThrow().singleRequest<DigitalCredentialGetRequest.OpenId4VpSigned>()
                            .data.request.typed<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(),
                        credentialIds = f.storedCredentialIds,
                        callingPackageName = callingPackageName,
                        callingOrigin = callingOrigin,
                    ) else dcApiVerifier.createAuthnRequest(reqOptions, DcApiCreationOptions.OpenId4VpUnsigned)
                        .getOrThrow().singleRequest<DigitalCredentialGetRequest.OpenId4VpUnsigned>().data
                        .let { authnRequest ->
                            RequestParametersFrom.OpenId4VpDcApiUnsigned(
                                parameters = authnRequest,
                                jsonString = joseCompliantSerializer.encodeToString(authnRequest),
                                credentialIds = f.storedCredentialIds,
                                callingPackageName = callingPackageName,
                                callingOrigin = callingOrigin,
                            )
                        }
                    val preparationState = f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest)
                        .getOrThrow()

                    val response = f.holderOid4vp.createAuthnErrorResponse(
                        OAuth2Exception.AccessDenied("user declined"),
                        preparationState,
                    ).getOrThrow().shouldBeInstanceOf<AuthenticationResponseResult.DcApi>()
                        .params.shouldBeInstanceOf<DigitalCredentialInterface>()

                    // neither `state` nor the description, and no encryption
                    joseCompliantSerializer.encodeToString<DigitalCredentialInterface>(response) shouldBe
                            """{"protocol":"$protocol","data":{"error":"access_denied"}}"""
                    dcApiVerifier.validateAuthnResponse(response, transactionId, callingOrigin).getOrThrow()
                        .shouldBeInstanceOf<AuthnResponseResult.Error>()
                        .error shouldBe OAuth2Error(error = "access_denied")
                }
            }

            test("DC API signed: an error response from an expected origin is processed") { f ->
                val transactionId = uuid4().toString()
                f.createSignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    )
                )
                val response = """{"protocol":"openid4vp-v1-signed","data":{"error":"access_denied"}}"""

                f.dcApiVerifier.validateAuthnResponse(response, transactionId, callingOrigin).getOrThrow()
                    .shouldBeInstanceOf<AuthnResponseResult.Error>().error shouldBe OAuth2Error(error = "access_denied")
            }

            test("DC API signed: an error response from an unexpected origin is not processed") { f ->
                val transactionId = uuid4().toString()
                f.createSignedAuthnRequest(
                    DcApiRequestOptions(
                        presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                        expectedOrigins = listOf(callingOrigin),
                        state = transactionId,
                    )
                )
                val response = """{"protocol":"openid4vp-v1-signed","data":{"error":"access_denied"}}"""

                f.dcApiVerifier.validateAuthnResponse(response, transactionId, "https://evil.example.com")
                    .exceptionOrNull().shouldNotBeNull().message.shouldNotBeNull() shouldContain "expected_origins"
            }

            test("DC API signed: parsed as DcApiSigned, validates and responds with OpenId4VpResponseSigned") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)

                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiSigned(
                    jwsTyped = signedRequest,
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = callingOrigin,
                )

                val preparationState = f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).getOrThrow()
                    .apply {
                        request.shouldBeInstanceOf<RequestParametersFrom.OpenId4VpDcApiSigned>()
                            .callingOrigin shouldBe callingOrigin
                    }

                f.holderOid4vp.finalizeAuthorizationResponse(preparationState).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.DcApi>()
                    .params.shouldBeInstanceOf<OpenId4VpResponseSigned>()
            }

            test("DC API signed: non-web origin validates and is used as the SD-JWT audience") { f ->
                val transactionId = uuid4().toString()
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(androidCallingOrigin),
                    state = transactionId,
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)
                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiSigned(
                    jwsTyped = signedRequest,
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = androidCallingOrigin,
                )

                val response = f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).getOrThrow()
                    .let { f.holderOid4vp.finalizeAuthorizationResponse(it).getOrThrow() }
                    .shouldBeInstanceOf<AuthenticationResponseResult.DcApi>()
                    .params.shouldBeInstanceOf<OpenId4VpResponseSigned>()

                f.dcApiVerifier.validateAuthnResponse(response, transactionId, androidCallingOrigin).getOrThrow()
                    .shouldBeInstanceOf<AuthnResponseResult>()
                    .singleAcceptedPresentation()
            }

            test("DC API multisigned: parsed as DcApiMultiSigned, validates and responds with OpenId4VpResponseMultiSigned") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)

                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiMultiSigned(
                    jwsTyped = JwsTyped<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(
                        listOf(signedRequest.raw.toFlattened())
                    ),
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = callingOrigin,
                )

                val preparationState = f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).getOrThrow()
                    .apply {
                        request.shouldBeInstanceOf<RequestParametersFrom.OpenId4VpDcApiMultiSigned>()
                            .callingOrigin shouldBe callingOrigin
                    }

                f.holderOid4vp.finalizeAuthorizationResponse(preparationState).getOrThrow()
                    .shouldBeInstanceOf<AuthenticationResponseResult.DcApi>()
                    .params.shouldBeInstanceOf<OpenId4VpResponseMultiSigned>()
            }

            test("DC API signed: wrong typ is rejected") { f ->
                // OpenID4VP 1.0, A.3.2.1 encodes the DC API signed request as "a request object as defined in
                // Section 5", so Section 5's "Wallets MUST NOT process Request Objects where the typ Header Parameter
                // is not present or does not have the value oauth-authz-req+jwt" applies here too
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                val payload = f.createSignedAuthnRequest(reqOptions).payload

                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiSigned(
                    jwsTyped = SignJwt<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(
                        EphemeralKeyWithoutCert(), JwsHeaderNone(), JwsHeaderOpenId4VpRequest
                    )(
                        JwsContentTypeConstants.JWT, payload, AuthenticationRequestParameters.serializer()
                    ).getOrThrow(),
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = callingOrigin,
                )

                f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).apply {
                    isFailure shouldBe true
                    exceptionOrNull()!!.message!! shouldContain "typ"
                }
            }

            test("DC API multisigned: every signature has to carry the typ, not just one") { f ->
                // one request object, several protected headers, see OpenID4VP 1.0, A.3.2.2: a verifier typing only the
                // signature we happen to rely on is not enough
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)
                val untyped = SignJwt<AuthenticationRequestParameters>(EphemeralKeyWithoutCert(), JwsHeaderNone())(
                    JwsContentTypeConstants.JWT, signedRequest.payload, AuthenticationRequestParameters.serializer()
                ).getOrThrow()

                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiMultiSigned(
                    jwsTyped = JwsTyped<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(
                        listOf(signedRequest.raw.toFlattened(), untyped.raw.toFlattened())
                    ),
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = callingOrigin,
                )

                f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).apply {
                    isFailure shouldBe true
                    exceptionOrNull()!!.message!! shouldContain "typ"
                }
            }

            test("DC API multisigned: origin mismatch rejects with InvalidRequest when expected_origins is set") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)

                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiMultiSigned(
                    jwsTyped = JwsTyped<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(
                        listOf(signedRequest.raw.toFlattened())
                    ),
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = "https://evil.example.com",  // does not match expectedOrigins
                )

                f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).apply {
                    isFailure shouldBe true
                    exceptionOrNull()!!.message!! shouldContain "expected_origins"
                }
            }

            test("DC API signed: origin mismatch rejects with InvalidRequest when expected_origins is set") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)

                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiSigned(
                    jwsTyped = signedRequest,
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = "https://evil.example.com",  // does not match expectedOrigins
                )

                f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).apply {
                    isFailure shouldBe true
                    exceptionOrNull()!!.message!! shouldContain "expected_origins"
                }
            }

            test("DC API signed: origins are compared as exact strings") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf("https://example.com/"),
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)
                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiSigned(
                    jwsTyped = signedRequest,
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = callingOrigin,
                )

                val result = f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest)

                result.isFailure shouldBe true
                result.exceptionOrNull()!!.message!! shouldContain "does not match expected_origins"
            }

            test("DC API signed: rejects a calling origin with a disallowed scheme") { f ->
                val ftpOrigin = "ftp://example.com"
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(ftpOrigin),
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)
                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiSigned(
                    jwsTyped = signedRequest,
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = ftpOrigin,
                )

                val result = f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest)

                result.isFailure shouldBe true
                result.exceptionOrNull()!!.message!! shouldContain "disallowed scheme"
            }

            test("DC API signed: accepts a scheme added to the allowlist") { f ->
                val httpOrigin = "http://localhost:8080"
                f.allowedOriginSchemes += "http"
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(httpOrigin),
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)
                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiSigned(
                    jwsTyped = signedRequest,
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = httpOrigin,
                )

                f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).getOrThrow()
            }

            test("DC API signed: rejects with InvalidRequest when expected_origins is missing") { f ->
                val reqOptions = DcApiRequestOptions(
                    presentationRequest = DcApiPresentationRequest.Raw(dcqlRequest),
                    responseMode = OpenIdConstants.ResponseMode.DcApi,
                    expectedOrigins = listOf(callingOrigin),
                )
                val signedRequest = f.createSignedAuthnRequest(reqOptions)

                // Simulate a (third-party) signed request that omits expected_origins entirely.
                val thirdPartySigner = SignJwt<JwsHeaderOpenId4VpRequest, AuthenticationRequestParameters>(
                    EphemeralKeyWithoutCert(), JwsHeaderJwk(), JwsHeaderOpenId4VpRequest
                )
                val withoutExpectedOrigins = thirdPartySigner(
                    JwsContentTypeConstants.OAUTH_AUTHZ_REQUEST,
                    signedRequest.payload.copy(expectedOrigins = null),
                    AuthenticationRequestParameters.serializer(),
                ).getOrThrow()
                val dcApiRequest = RequestParametersFrom.OpenId4VpDcApiSigned(
                    jwsTyped = withoutExpectedOrigins,
                    credentialIds = f.storedCredentialIds,
                    callingPackageName = callingPackageName,
                    callingOrigin = callingOrigin,
                )

                f.holderOid4vp.startAuthorizationResponsePreparation(dcApiRequest).apply {
                    isFailure shouldBe true
                    exceptionOrNull()!!.message!! shouldContain "expected_origins must be set"
                }
            }
        }
    }
}

/** Extracts the single [DigitalCredentialGetRequest] of the expected protocol, as a wallet would receive it. */
private inline fun <reified T : DigitalCredentialGetRequest> CredentialRequestOptions.singleRequest(): T =
    digital.requests.shouldBeSingleton().first().shouldBeInstanceOf<T>()
