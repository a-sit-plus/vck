package at.asitplus.wallet.lib.openid

import at.asitplus.dcapi.DCAPIHandover
import at.asitplus.dcapi.DCAPIHandover.Companion.TYPE_DCAPI
import at.asitplus.dcapi.DCAPIInfo
import at.asitplus.dcapi.DCAPIResponse
import at.asitplus.dcapi.EncryptedResponse
import at.asitplus.dcapi.EncryptedResponseData
import at.asitplus.dcapi.IsoMdocResponse
import at.asitplus.dcapi.request.IsoMdocRequest
import at.asitplus.dcapi.request.verifier.CredentialRequestOptions
import at.asitplus.dcapi.request.verifier.DigitalCredentialGetRequest
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.DeviceRequest
import at.asitplus.iso.DeviceResponse
import at.asitplus.iso.DocRequest
import at.asitplus.iso.DocRequestInfo
import at.asitplus.iso.Document
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.ItemsRequest
import at.asitplus.iso.ItemsRequestList
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.iso.OtherDocument
import at.asitplus.iso.SessionTranscript
import at.asitplus.iso.SingleItemsRequest
import at.asitplus.iso.serializeOrigin
import at.asitplus.iso.sha256
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.RequestParametersFrom
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.supreme.asymmetric.HPKE
import at.asitplus.testballoon.matrix.fixture
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.ClaimSelection
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.RequestedCredentialSet
import at.asitplus.wallet.lib.RequestedPresentation
import at.asitplus.wallet.lib.agent.CreatePresentationResult
import at.asitplus.wallet.lib.agent.EphemeralEncryptionKeyService
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Holder
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.PresentationRequestParameters
import at.asitplus.wallet.lib.agent.PresentationResponseParameters
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.validation.relyingParty.ReaderAuthenticationVerifier
import at.asitplus.wallet.lib.cbor.CoseHeaderCertificate
import at.asitplus.wallet.lib.cbor.CoseHeaderNone
import at.asitplus.wallet.lib.cbor.SignCose
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_DATE_OF_BIRTH
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider.issueAndStoreIsoMdoc
import at.asitplus.wallet.lib.utils.DefaultMapStore
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialTrustScope
import at.asitplus.wallet.lib.validation.CredentialTrustScopes
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.ProtocolResponseChecks
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.mdl.MDL_DOCTYPE
import at.asitplus.wallet.mdl.MDL_NAMESPACE
import at.asitplus.wallet.mdl.MobileDrivingLicenceDataElements.AGE_OVER_18
import com.benasher44.uuid.uuid4
import io.github.z4kn4fein.semver.Version
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.coroutines.runBlocking
import kotlinx.datetime.LocalDate
import kotlinx.serialization.encodeToByteArray
import kotlin.time.Duration.Companion.minutes

/**
 * Tests [DcApiVerifier] against a simulated wallet performing an ISO/IEC 18013-7 Annex C
 * presentation over the Digital Credentials API, analogous to [OpenId4VpDcApiProtocolTest].
 */
val Iso180137AnnexCProtocolTest by matrixSuite {

    val callingOrigin = "https://example.com"

    val requestedCredential = RequestedCredential.Mdoc(
        AtomicAttribute2023,
        MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME),
        MdocClaimReference(AtomicAttribute2023, CLAIM_DATE_OF_BIRTH),
    )
    val deviceRequest = CredentialPresentationRequestBuilder(requestedCredential).toIsoDeviceRetrievalRequest()

    // date_of_birth instead of age_over_18, which the mdoc lacks, and an mDL, which the holder lacks, only if available
    val typedPresentation = RequestedPresentation(
        RequestedCredentialSet.oneOf(
            setOf(
                RequestedCredential.Mdoc(
                    AtomicAttribute2023,
                    ClaimSelection.Alternatives(
                        setOf(MdocClaimReference(AtomicAttribute2023, AGE_OVER_18)),
                        setOf(MdocClaimReference(AtomicAttribute2023, CLAIM_DATE_OF_BIRTH)),
                    ),
                )
            )
        ),
        RequestedCredentialSet.optional(
            setOf(RequestedCredential.Mdoc(MDL_DOCTYPE, MdocClaimReference(MDL_NAMESPACE, AGE_OVER_18)))
        ),
    )

    HolderKeyType.entries.asData(nameFn = { "$it" }) - { holderKeyType ->

        fixture {
            runBlocking {
                val holderKeyMaterial: KeyMaterial = holderKeyType.create()
                val issuerKey = EphemeralKeyWithSelfSignedCert()
                val issuer = IssuerAgent(
                    keyMaterial = issuerKey,
                    identifier = "https://issuer.example.com/".toUri(),
                    randomSource = RandomSource.Default,
                )
                val holderAgent = HolderAgent(
                    holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial),
                ).also { agent ->
                    issueAndStoreIsoMdoc(agent, holderKeyMaterial, issuer)
                }
                val storedCredentials = holderAgent.getCredentials().shouldNotBeNull()
                val storedMdocId = storedCredentials.single().calcDcApiId()
                val verifierKey = EphemeralKeyWithoutCert()
                object {
                    val issuerKeyMaterial = issuerKey

                    /** The identifier of the stored mdoc, as the platform passes it back when the user selects it. */
                    val mdocCredentialId = storedMdocId
                    val dcApiHolder = DcApiHolder(holder = holderAgent)
                    val ephemeralKeyStore = DefaultMapStore<String, String>()
                    val stateToIsoMdocRequestStore = DefaultMapStore<String, IsoMdocRequest>()
                    val verifier = DcApiVerifier(
                        keyMaterial = verifierKey,
                        clientIdScheme = ClientIdScheme.PreRegistered(
                            clientId = "dc-api-rp-${uuid4()}",
                            redirectUri = "https://example.com/callback",
                        ),
                        stateToIsoMdocRequestStore = stateToIsoMdocRequestStore,
                        ephemeralEncryptionKeyService = EphemeralEncryptionKeyService(ephemeralKeyStore),
                        credentialValidator = CredentialValidator(
                            trustAnchors = CredentialTrustScopes(
                                CredentialTrustScope(
                                    credentialIdentifiers = setOf(AtomicAttribute2023.isoDocType),
                                    source = "test issuer",
                                    issuance = { setOfNotNull(issuerKey.getCertificate()) },
                                    status = { emptySet() },
                                )
                            ),
                        ),
                        // The status list of the issuer is not published in this test
                        presentationPolicy = ValidationPolicy(
                            trust = TrustPolicy.RequireAuthorizedSigner,
                            status = StatusPolicy.Skip,
                            timeLeeway = 5.minutes,
                            requireTimeliness = true,
                        ),
                    )

                    /** Extracts the Annex C request from the browser-facing [CredentialRequestOptions]. */
                    suspend fun createIsoMdocRequest(transactionId: String): IsoMdocRequest = verifier
                        .createAuthnRequest(
                            DcApiRequestOptions(
                                presentationRequest = DcApiPresentationRequest.Raw(deviceRequest),
                                responseMode = OpenIdConstants.ResponseMode.DcApi,
                                expectedOrigins = listOf(callingOrigin),
                                state = transactionId,
                            ),
                            DcApiCreationOptions.Iso180137AnnexC,
                        ).getOrThrow()
                        .digital.requests.shouldBeSingleton().first()
                        .shouldBeInstanceOf<DigitalCredentialGetRequest.IsoMdoc>()
                        .data

                    /** Extracts the Annex C request of [options] from the browser-facing [CredentialRequestOptions]. */
                    suspend fun createIsoMdocRequest(options: DcApiRequestOptions): IsoMdocRequest = verifier
                        .createAuthnRequest(options, DcApiCreationOptions.Iso180137AnnexC).getOrThrow()
                        .digital.requests.shouldBeSingleton().first()
                        .shouldBeInstanceOf<DigitalCredentialGetRequest.IsoMdoc>()
                        .data

                    /** The wallet's encrypted response to the `DeviceRequest` of [isoMdocRequest] itself. */
                    suspend fun walletResponseToDeviceRequest(isoMdocRequest: IsoMdocRequest): DCAPIResponse {
                        val deviceResponse = holderAgent.createDefaultPresentation(
                            request = PresentationRequestParameters(
                                nonce = uuid4().toString(), // not relevant for mdoc device authentication
                                audience = callingOrigin,
                                calcIsoSessionTranscript = { sessionTranscriptFor(isoMdocRequest, callingOrigin) },
                            ),
                            credentialPresentationRequest = CredentialPresentationRequest.IsoDeviceRetrieval(
                                isoMdocRequest.deviceRequest
                            ),
                        ).getOrThrow().shouldBeInstanceOf<PresentationResponseParameters.DeviceRetrievalParameters>()
                            .deviceResponse
                        return sealDeviceResponse(isoMdocRequest, callingOrigin, deviceResponse)
                    }

                    /** The ephemeral encryption key the verifier created for the request identified by [state]. */
                    suspend fun storedEphemeralKey(state: String): EcdsaPrivateKey.WithPublicKey =
                        PrivateKey.fromAsn1(ephemeralKeyStore.get(state).shouldNotBeNull())
                            .shouldBeInstanceOf<EcdsaPrivateKey.WithPublicKey>()

                    suspend fun walletResponse(
                        isoMdocRequest: IsoMdocRequest,
                        origin: String = callingOrigin,
                    ) = createWalletResponse(holderAgent, isoMdocRequest, origin, requestedCredential)

                    suspend fun deviceResponse(isoMdocRequest: IsoMdocRequest) =
                        createDeviceResponse(holderAgent, isoMdocRequest, callingOrigin, requestedCredential)
                }
            }
        } - {

            test("createAuthnRequest renders device request and encryption info, and remembers the request") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId).apply {
                    deviceRequest.deviceRequest.docRequests.shouldBeSingleton().first().itemsRequest.value.apply {
                        docType shouldBe AtomicAttribute2023.isoDocType
                        namespaces[AtomicAttribute2023.isoNamespace]!!.entries shouldBe listOf(
                            SingleItemsRequest(CLAIM_GIVEN_NAME, false),
                            SingleItemsRequest(CLAIM_DATE_OF_BIRTH, false),
                        )
                    }
                    encryptionInfo.type shouldBe TYPE_DCAPI
                    encryptionInfo.encryptionParameters.nonce.shouldNotBeNull()
                    // the recipient key is ephemeral for this request, its private part kept for [validateIsoResponse]
                    encryptionInfo.encryptionParameters.recipientPublicKey.toPublicKey() shouldBe
                            f.storedEphemeralKey(transactionId).publicKey
                }

                f.stateToIsoMdocRequestStore.get(transactionId) shouldBe isoMdocRequest
            }

            test("createAuthnRequest uses a fresh encryption key for every request") { f ->
                val first = f.createIsoMdocRequest(uuid4().toString())
                val second = f.createIsoMdocRequest(uuid4().toString())

                first.encryptionInfo.encryptionParameters.recipientPublicKey shouldNotBe
                        second.encryptionInfo.encryptionParameters.recipientPublicKey
            }

            test("Annex C walk-through: wallet response validates and contains requested claims") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)

                val dcApiResponse = f.walletResponse(isoMdocRequest)

                val result = f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).getOrThrow()

                result.shouldBeInstanceOf<Iso180137AnnexCWrapper>().acceptedDocuments().shouldBeSingleton().first()
                    .issuerSignedItems.apply {
                        firstOrNull { it.elementIdentifier == CLAIM_GIVEN_NAME }
                            .shouldNotBeNull().elementValue shouldBe "Susanne"
                        firstOrNull { it.elementIdentifier == CLAIM_DATE_OF_BIRTH }
                            .shouldNotBeNull().elementValue shouldBe LocalDate(1990, 1, 1)
                    }
                result.validationReport.decision shouldBe ValidationDecision.ACCEPTED
                result.presentationValidations.shouldBeSingleton().first().presentation
                    .shouldBeInstanceOf<ValidatedPresentation.MdocDocument>()
                    .document.docType shouldBe AtomicAttribute2023.isoDocType
            }

            test("DC API holder presents by default the mdoc the platform selected") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)
                val state = f.dcApiHolder.startAuthorizationResponsePreparation(
                    RequestParametersFrom.IsoMdocDcApi(
                        parameters = RequestParametersFrom.IsoMdocDcApi.IsoMdocRequestWrapper(isoMdocRequest),
                        jsonString = "",
                        credentialIds = listOf(f.mdocCredentialId),
                        callingOrigin = callingOrigin,
                    )
                ).getOrThrow()

                val response = f.dcApiHolder.finalizeAuthorizationResponse(state).getOrThrow()

                f.verifier.validateAuthnResponse(response, transactionId, callingOrigin).getOrThrow()
                    .shouldBeInstanceOf<Iso180137AnnexCWrapper>().apply {
                        validationReport.decision shouldBe ValidationDecision.ACCEPTED
                        acceptedDocuments().shouldBeSingleton().first().issuerSignedItems
                            .firstOrNull { it.elementIdentifier == CLAIM_GIVEN_NAME }
                            .shouldNotBeNull().elementValue shouldBe "Susanne"
                    }
            }

            test("the report rejects a response without a requested document") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)
                val withoutDocuments = f.deviceResponse(isoMdocRequest).copy(documents = emptyArray())

                val result = f.verifier.validateIsoResponse(
                    receivedData = sealDeviceResponse(isoMdocRequest, callingOrigin, withoutDocuments),
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>()

                result.validationReport.apply {
                    decision shouldBe ValidationDecision.REJECTED
                    checks.shouldBeInstanceOf<ProtocolResponseChecks>().submissionRequirements
                        .shouldBeInstanceOf<CheckOutcome.Failed>()
                }
            }

            "a non-key-bound mdoc is accepted only if the document request supports it" - { f ->
                listOf(
                    null to ValidationDecision.REJECTED,
                    true to ValidationDecision.ACCEPTED,
                ).asData(nameFn = { "nonKeyBoundSupported=${it.first}" }) test { (nonKeyBoundSupported, expected) ->
                    val transactionId = uuid4().toString()
                    val isoMdocRequest = f.createIsoMdocRequest(
                        DcApiRequestOptions(
                            presentationRequest = DcApiPresentationRequest.Raw(
                                deviceRequest.withNonKeyBoundSupported(nonKeyBoundSupported)
                            ),
                            responseMode = OpenIdConstants.ResponseMode.DcApi,
                            expectedOrigins = listOf(callingOrigin),
                            state = transactionId,
                        )
                    )
                    val document = f.deviceResponse(isoMdocRequest).documents.shouldNotBeNull().single()
                    val nonKeyBound = DeviceResponse(
                        parsedVersion = Version(1, 0),
                        documents = arrayOf(document.withoutKeyBinding(f.issuerKeyMaterial)),
                        status = 0U,
                    )

                    val result = f.verifier.validateIsoResponse(
                        receivedData = sealDeviceResponse(isoMdocRequest, callingOrigin, nonKeyBound),
                        externalId = transactionId,
                        expectedOrigin = callingOrigin,
                    ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>()

                    result.validationReport.decision shouldBe expected
                }
            }

            test("replay: the same wallet response must not be accepted twice") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)

                val dcApiResponse = f.walletResponse(isoMdocRequest)

                f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>().acceptedDocuments().shouldBeSingleton()

                // there is no nonce to consume in this flow, so the stored request is what makes it single-use:
                // resubmitting the very same encrypted device response must not validate again
                f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).isFailure shouldBe true
                f.stateToIsoMdocRequestStore.get(transactionId).shouldBeNull()
            }

            test("replay through the public API must not be accepted twice either") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)

                val dcApiResponse = IsoMdocResponse(f.walletResponse(isoMdocRequest))

                f.verifier.validateAuthnResponse(
                    input = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>()

                f.verifier.validateAuthnResponse(
                    input = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).isFailure shouldBe true
            }

            "an error status of the wallet's device response is returned, ending the request (FDIS 18013-5, 9.3.7)" - { f ->
                listOf(10U, 11U, 12U).asData() test { status ->
                    val transactionId = uuid4().toString()
                    val isoMdocRequest = f.createIsoMdocRequest(transactionId)
                    val dcApiResponse = IsoMdocResponse(
                        sealDeviceResponse(
                            isoMdocRequest,
                            callingOrigin,
                            DeviceResponse(Version(1, 0), status = status),
                        )
                    )

                    f.verifier.validateAuthnResponse(dcApiResponse, transactionId, callingOrigin)
                        .getOrThrow() shouldBe Iso180137AnnexCError(status)

                    f.verifier.validateAuthnResponse(dcApiResponse, transactionId, callingOrigin)
                        .isFailure shouldBe true
                }
            }

            test("a device response with an error status and documents is rejected") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)
                val withDocuments = f.deviceResponse(isoMdocRequest).copy(status = 10U)

                f.verifier.validateIsoResponse(
                    receivedData = sealDeviceResponse(isoMdocRequest, callingOrigin, withDocuments),
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).exceptionOrNull().shouldNotBeNull()
                    .message.shouldNotBeNull() shouldContain "must not contain documents"
            }

            test("a device response with an error status and documents of another format is rejected") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)
                val withOtherDocuments = DeviceResponse(
                    parsedVersion = Version(1, 0),
                    status = 10U,
                    otherDocuments = arrayOf(OtherDocument(DocRequestInfo.DOC_FORMAT_SD_JWT, byteArrayOf(1))),
                )

                val result = f.verifier.validateIsoResponse(
                    receivedData = sealDeviceResponse(isoMdocRequest, callingOrigin, withOtherDocuments),
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                )

                result.exceptionOrNull().shouldNotBeNull()
                    .message.shouldNotBeNull() shouldContain "must not contain documents"
            }

            test("a rejected attempt consumes the transaction id, so the genuine response is not accepted later") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)

                val dcApiResponse = f.walletResponse(isoMdocRequest)

                // fails on the session transcript, but has consumed the stored request
                f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = "https://evil.example.com",
                ).isFailure shouldBe true

                f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).isFailure shouldBe true
            }

            test("public API forwards the expected origin for Annex C") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)

                f.verifier.validateAuthnResponse(
                    input = IsoMdocResponse(f.walletResponse(isoMdocRequest)),
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>()
            }

            test("mixed-case configured host matches the browser's lowercase origin") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)

                f.verifier.validateAuthnResponse(
                    input = IsoMdocResponse(
                        f.walletResponse(isoMdocRequest, "https://macbook-air.local:8443")
                    ),
                    externalId = transactionId,
                    expectedOrigin = "https://MacBook-Air.local:8443",
                ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>()
            }

            test("origin mismatch: session transcript differs, device signature verification fails") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)

                val dcApiResponse = f.walletResponse(isoMdocRequest)

                f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = "https://evil.example.com",
                ).isFailure shouldBe true
            }

            test("wallet responding to a different encryption info fails validation") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)
                // wallet answers a request with the same decryption key, but a different nonce,
                // i.e. its session transcript is not the one the verifier will calculate
                val otherRequest = isoMdocRequest.copy(
                    encryptionInfo = isoMdocRequest.encryptionInfo.copy(
                        encryptionParameters = isoMdocRequest.encryptionInfo.encryptionParameters.copy(
                            nonce = ByteArray(16) { it.toByte() }
                        )
                    )
                )

                val dcApiResponse = f.walletResponse(otherRequest)

                f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).isFailure shouldBe true
            }

            test("response with a document of a different docType than requested fails validation") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)
                // same encryption info (so decryption and device signature verification succeed),
                // but the stored request asks for a different docType than the wallet presents
                f.stateToIsoMdocRequestStore.put(
                    transactionId,
                    isoMdocRequest.copy(
                        deviceRequest = DeviceRequest(
                            parsedVersion = Version(1, 0),
                            docRequests = arrayOf(
                                DocRequest(
                                    ByteStringWrapper(
                                        ItemsRequest(
                                            docType = "org.iso.18013.5.1.mDL",
                                            namespaces = mapOf(
                                                "org.iso.18013.5.1" to ItemsRequestList(
                                                    listOf(SingleItemsRequest("family_name", false))
                                                )
                                            ),
                                        )
                                    )
                                )
                            ),
                        )
                    )
                )

                val dcApiResponse = f.walletResponse(isoMdocRequest)

                f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).isFailure shouldBe true
            }

            test("unknown transaction id fails validation") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)

                val dcApiResponse = f.walletResponse(isoMdocRequest)

                f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = "unknown-${uuid4()}",
                    expectedOrigin = callingOrigin,
                ).isFailure shouldBe true
            }

            test("tampered ciphertext fails validation") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(transactionId)

                val dcApiResponse = f.walletResponse(isoMdocRequest)
                val tampered = dcApiResponse.response.encryptedResponseData.cipherText
                    .also { it[0] = (it[0].toInt() xor 0x01).toByte() }
                    .let {
                        DCAPIResponse(
                            EncryptedResponse(
                                TYPE_DCAPI,
                                EncryptedResponseData(dcApiResponse.response.encryptedResponseData.enc, it)
                            )
                        )
                    }

                f.verifier.validateIsoResponse(
                    receivedData = tampered,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).isFailure shouldBe true
            }

            test("a typed request with an alternative and an optional set: the wallet's response validates") { f ->
                val transactionId = uuid4().toString()
                val isoMdocRequest = f.createIsoMdocRequest(
                    DcApiRequestOptions(
                        typedPresentation,
                        state = transactionId,
                        expectedOrigins = listOf(callingOrigin),
                        responseMode = OpenIdConstants.ResponseMode.DcApi,
                    )
                )
                val dcApiResponse = f.walletResponseToDeviceRequest(isoMdocRequest)

                val result = f.verifier.validateIsoResponse(
                    receivedData = dcApiResponse,
                    externalId = transactionId,
                    expectedOrigin = callingOrigin,
                ).getOrThrow()

                result.shouldBeInstanceOf<Iso180137AnnexCWrapper>().apply {
                    validationReport.decision shouldBe ValidationDecision.ACCEPTED
                    acceptedDocuments().shouldBeSingleton().first().issuerSignedItems
                        .map { it.elementIdentifier } shouldBe listOf(CLAIM_DATE_OF_BIRTH)
                }
            }

            test("without a certificate in the key material, document requests carry no readerAuth") { f ->
                f.createIsoMdocRequest(uuid4().toString()).deviceRequest.docRequests.forEach {
                    it.readerAuth.shouldBeNull()
                }
            }
        }
    }

    test("a typed request with use cases is signed with readerAuthAll, which authenticates them for the wallet") {
        val wrpac = EphemeralKeyWithSelfSignedCert()
        val verifier = DcApiVerifier(
            clientIdScheme = ClientIdScheme.CertificateHash(
                chain = listOf(wrpac.getCertificate()!!),
                redirectUri = "https://example.com/callback",
            ),
            keyMaterial = wrpac,
        )
        val options = DcApiRequestOptions(
            typedPresentation,
            expectedOrigins = listOf(callingOrigin),
            responseMode = OpenIdConstants.ResponseMode.DcApi,
        )
        val isoMdocRequest = verifier.createAuthnRequest(options, DcApiCreationOptions.Iso180137AnnexC).getOrThrow()
            .digital.requests.shouldBeSingleton().first()
            .shouldBeInstanceOf<DigitalCredentialGetRequest.IsoMdoc>().data

        val reader = ReaderAuthenticationVerifier()
            .authenticate(isoMdocRequest.deviceRequest, sessionTranscriptFor(isoMdocRequest, callingOrigin))

        reader.getOrThrow().deviceRequestInfoAuthenticated shouldBe true
        isoMdocRequest.deviceRequest.docRequests.forEach { it.readerAuth.shouldNotBeNull() }
    }

    test("readerAuth binds the WRPAC and the WRPRC to the calling origin, as verified by the wallet") {
        val wrpac = EphemeralKeyWithSelfSignedCert()
        val verifier = DcApiVerifier(
            clientIdScheme = ClientIdScheme.CertificateHash(
                chain = listOf(wrpac.getCertificate()!!),
                redirectUri = "https://example.com/callback",
            ),
            keyMaterial = wrpac,
        )
        val euWrprc = byteArrayOf(0xD2.toByte(), 0x84.toByte(), 0x40, 0xA0.toByte(), 0xF6.toByte(), 0x40)
        val requestOptions = verifier.createAuthnRequest(
            DcApiRequestOptions(
                presentationRequest = DcApiPresentationRequest.Raw(deviceRequest),
                responseMode = OpenIdConstants.ResponseMode.DcApi,
                expectedOrigins = listOf(callingOrigin),
                registrationCertificate = RelyingPartyRegistrationCertificate(cwt = euWrprc),
            ),
            DcApiCreationOptions.Iso180137AnnexC,
        ).getOrThrow()
        // the browser hands the request to the wallet as JSON
        val isoMdocRequest = joseCompliantSerializer.decodeFromString<CredentialRequestOptions>(
            joseCompliantSerializer.encodeToString(requestOptions)
        ).digital.requests.shouldBeSingleton().first()
            .shouldBeInstanceOf<DigitalCredentialGetRequest.IsoMdoc>().data
        isoMdocRequest.deviceRequest.docRequests.forEach {
            it.itemsRequest.value.requestInfo.shouldNotBeNull().euWrprc shouldBe euWrprc
        }

        suspend fun transcriptFor(origin: String) = IsoMdocDcapiResponseBuilder.sessionTranscriptFor(
            RequestParametersFrom.IsoMdocDcApi(
                parameters = RequestParametersFrom.IsoMdocDcApi.IsoMdocRequestWrapper(isoMdocRequest),
                jsonString = "",
                callingOrigin = origin,
            )
        )
        ReaderAuthenticationVerifier().authenticate(isoMdocRequest.deviceRequest, transcriptFor(callingOrigin))
            .getOrThrow().chains.shouldBeSingleton().first().first().asn1.toDer() shouldBe
                wrpac.getCertificate()!!.asn1.toDer()
        ReaderAuthenticationVerifier()
            .authenticate(isoMdocRequest.deviceRequest, transcriptFor("https://other.example.com"))
            .isFailure shouldBe true
    }
}

/**
 * Simulates the wallet: computes the Annex C session transcript from the received [isoMdocRequest]
 * and its own [origin], creates a device response with the device signature over that transcript,
 * and encrypts it to the verifier's public key from the encryption info.
 */
private suspend fun createWalletResponse(
    holder: Holder,
    isoMdocRequest: IsoMdocRequest,
    origin: String,
    requestedCredential: RequestedCredential,
): DCAPIResponse = sealDeviceResponse(
    isoMdocRequest,
    origin,
    createDeviceResponse(holder, isoMdocRequest, origin, requestedCredential),
)

private suspend fun sessionTranscriptFor(isoMdocRequest: IsoMdocRequest, origin: String) = SessionTranscript.DcApi(
    DCAPIHandover(
        type = TYPE_DCAPI,
        hash = coseCompliantSerializer.encodeToByteArray(
            DCAPIInfo(isoMdocRequest.encryptionInfo, origin.serializeOrigin()!!)
        ).sha256(),
    )
)

private suspend fun createDeviceResponse(
    holder: Holder,
    isoMdocRequest: IsoMdocRequest,
    origin: String,
    requestedCredential: RequestedCredential,
): DeviceResponse {
    val sessionTranscript = sessionTranscriptFor(isoMdocRequest, origin)
    val calcIsoSessionTranscript = { sessionTranscript }
    return holder.createDefaultPresentation(
        request = PresentationRequestParameters(
            nonce = uuid4().toString(), // not relevant for mdoc device authentication
            audience = origin,
            calcIsoSessionTranscript = calcIsoSessionTranscript
        ),
        credentialPresentationRequest = CredentialPresentationRequestBuilder(requestedCredential).toDCQLRequest(),
    ).getOrThrow()
        .shouldBeInstanceOf<PresentationResponseParameters.DCQLParameters>()
        .verifiablePresentations.values.shouldBeSingleton().first().shouldBeSingleton().first()
        .shouldBeInstanceOf<CreatePresentationResult.DeviceResponse>()
        .deviceResponse
}

private fun CredentialPresentationRequest.IsoDeviceRetrieval.withNonKeyBoundSupported(supported: Boolean?) = copy(
    deviceRequest = deviceRequest.copy(
        docRequests = deviceRequest.docRequests.map { docRequest ->
            val itemsRequest = docRequest.itemsRequest.value
            val requestInfo = (itemsRequest.requestInfo ?: DocRequestInfo()).copy(nonKeyBoundSupported = supported)
            DocRequest(ByteStringWrapper(itemsRequest.copy(requestInfo = requestInfo)))
        }.toTypedArray()
    )
)

/** This document of a non-key-bound mdoc, see [IssuerSigned.withoutKeyBinding], and without `deviceSigned`. */
private suspend fun Document.withoutKeyBinding(issuerKey: KeyMaterial): Document =
    Document(docType, issuerSigned.withoutKeyBinding(issuerKey))

/** This mdoc as a non-key-bound one: without `deviceKeyInfo` in the MSO, signed again with [issuerKey]. */
internal suspend fun IssuerSigned.withoutKeyBinding(issuerKey: KeyMaterial): IssuerSigned {
    val mso = issuerAuth.payload.shouldNotBeNull().copy(deviceKeyInfo = null)
    val issuerAuth = SignCose<CoseHeaderMdoc, MobileSecurityObject>(
        issuerKey, CoseHeaderMdoc, CoseHeaderNone(), CoseHeaderCertificate()
    )(null, mso, MobileSecurityObject.serializer()).getOrThrow()
    return IssuerSigned.fromIssuerSignedLists(namespaces.shouldNotBeNull(), issuerAuth)
}

/** Encrypts [deviceResponse] as the wallet does for ISO/IEC 18013-7 Annex C, for the calling [origin]. */
private suspend fun sealDeviceResponse(
    isoMdocRequest: IsoMdocRequest,
    origin: String,
    deviceResponse: DeviceResponse,
): DCAPIResponse {
    val sealed = hpke.SealBase(
        pkR = isoMdocRequest.encryptionInfo.encryptionParameters.recipientPublicKey
            .toPublicKey() as EcdsaPublicKey,
        info = coseCompliantSerializer.encodeToByteArray(sessionTranscriptFor(isoMdocRequest, origin)),
        aad = byteArrayOf(),
        pt = coseCompliantSerializer.encodeToByteArray(deviceResponse),
    )
    return DCAPIResponse(
        EncryptedResponse(TYPE_DCAPI, EncryptedResponseData(sealed.encapsulatedSecret, sealed.ciphertext))
    )
}

/** Cipher suite to encrypt responses acc. to ISO/IEC 18013-7 Annex C */
private val hpke = HPKE(HPKE.KEM.DHKEM_P256_HKDF_SHA256, HPKE.KDF.HKDF_SHA256, HPKE.AEAD.AES_128_GCM)
