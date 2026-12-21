package at.asitplus.wallet.lib.openid

import at.asitplus.dcapi.DCAPIHandover.Companion.TYPE_DCAPI
import at.asitplus.dcapi.DCAPIInfo
import at.asitplus.dcapi.DCAPIResponse
import at.asitplus.dcapi.IsoMdocResponse
import at.asitplus.dcapi.request.verifier.DigitalCredentialGetRequest
import at.asitplus.iso.DeviceAuthentication
import at.asitplus.iso.DeviceNameSpaces
import at.asitplus.iso.DeviceSignedItem
import at.asitplus.iso.DeviceSignedItemList
import at.asitplus.iso.ElementValue
import at.asitplus.iso.IssuerSignedItem
import at.asitplus.iso.serializeOrigin
import at.asitplus.iso.sha256
import at.asitplus.openid.ClaimDescription
import at.asitplus.openid.OidcUserInfo
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.openid.OpenId4VciClaimsPathPointer
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.RequestParametersFrom
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.cosef.io.ByteStringWrapper
import at.asitplus.signum.indispensable.cosef.io.CborRaw
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.supreme.asymmetric.HPKE
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.CredentialToBeIssued
import at.asitplus.wallet.lib.agent.EphemeralEncryptionKeyService
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Holder
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.IsoDeviceRetrievalMatchingResult
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.toDefaultCredentialPresentation
import at.asitplus.wallet.lib.agent.toStoreCredentialInput
import at.asitplus.wallet.lib.agent.validation.relyingParty.MissingRegistrationCertificateException
import at.asitplus.wallet.lib.agent.validation.relyingParty.UnsupportedWrpRequestException
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.CredentialPresentation
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.utils.DefaultMapStore
import at.asitplus.wallet.lib.validation.AccessCertificateChecks
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.RegistrationPolicy
import at.asitplus.wallet.lib.validation.RelyingPartyChecks
import at.asitplus.wallet.lib.validation.ValidationDecision
import io.kotest.assertions.throwables.shouldThrowAny
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.encodeToByteArray
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

@OptIn(SecretExposure::class)
val IsoMdocDcapiResponseBuilderTest by matrixSuite {
    test("session transcript matches verifier inputs") {
        val fixture = dcapiFixture()

        val walletTranscript = IsoMdocDcapiResponseBuilder.sessionTranscriptFor(fixture.walletRequest)
        val verifierTranscript = at.asitplus.iso.SessionTranscript.DcApi(
            at.asitplus.dcapi.DCAPIHandover(
                type = TYPE_DCAPI,
                hash = coseCompliantSerializer.encodeToByteArray(
                    DCAPIInfo(
                        encryptionInfo = fixture.walletRequest.parameters.isoMdocRequest.encryptionInfo,
                        serializedOrigin = ORIGIN.serializeOrigin() ?: error("Invalid origin")
                    )
                ).sha256()
            )
        )

        coseCompliantSerializer.encodeToByteArray(verifierTranscript).contentEquals(
            coseCompliantSerializer.encodeToByteArray(walletTranscript)
        ) shouldBe true
    }

    test("HPKE roundtrip requires same session transcript bytes") {
        val fixture = dcapiFixture()
        val encodedTranscript = coseCompliantSerializer.encodeToByteArray(
            IsoMdocDcapiResponseBuilder.sessionTranscriptFor(fixture.walletRequest)
        )
        val plaintext = "device-response".encodeToByteArray()

        val pkR = fixture.walletRequest.parameters.isoMdocRequest.encryptionInfo.encryptionParameters
            .recipientPublicKey.toPublicKey()
            .shouldBeInstanceOf<EcdsaPublicKey>()

        val sealed = hpke.SealBase(
            pkR = pkR,
            info = encodedTranscript,
            aad = ByteArray(0),
            pt = plaintext,
        )

        val skR = PrivateKey.fromAsn1(fixture.verifierKeyPem)
            .shouldBeInstanceOf<EcdsaPrivateKey.WithPublicKey>()

        hpke.OpenBase(
            enc = sealed.encapsulatedSecret,
            skR = skR,
            info = encodedTranscript,
            aad = byteArrayOf(),
            ct = sealed.ciphertext,
        ).contentEquals(plaintext) shouldBe true

        shouldThrowAny {
            hpke.OpenBase(
                enc = sealed.encapsulatedSecret,
                skR = skR,
                info = encodedTranscript + byteArrayOf(0x00),
                aad = byteArrayOf(),
                ct = sealed.ciphertext,
            )
        }
    }

    test("device authentication payload keeps device namespace bytes stable") {
        val fixture = dcapiFixture()
        val deviceNameSpaceBytes = ByteStringWrapper(
            DeviceNameSpaces(
                mapOf(
                    ConstantIndex.AtomicAttribute2023.isoNamespace to DeviceSignedItemList(
                        listOf(DeviceSignedItem(ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME, ElementValue.text("Susanne")))
                    )
                )
            )
        )
        val deviceAuthentication = DeviceAuthentication(
            type = DeviceAuthentication.TYPE,
            sessionTranscript = IsoMdocDcapiResponseBuilder.sessionTranscriptFor(fixture.walletRequest),
            docType = ConstantIndex.AtomicAttribute2023.isoDocType,
            namespaces = deviceNameSpaceBytes,
        )

        val walletSidePayload = CborRaw.deserialize(
            coseCompliantSerializer.encodeToByteArray(ByteStringWrapper(deviceAuthentication))
        ).tagged(24u).encoded
        val verifierSidePayload = CborRaw.deserialize(coseCompliantSerializer.encodeToByteArray(deviceAuthentication))
            .embedded().encoded

        walletSidePayload.contentEquals(verifierSidePayload) shouldBe true
    }

    test("encrypted Annex C response validates device signature") {
        val fixture = dcapiFixture()
        val holderKey = EphemeralKeyWithoutCert()
        val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey))
        holderAgent.storeForTest(
            IssuerAgent(
                keyMaterial = EphemeralKeyWithSelfSignedCert(),
                identifier = "https://issuer.example.com/".toUri(),
            ).issueCredential(isoCredential(holderKey.publicKey))
                .getOrThrow()
                .toStoreCredentialInput(),
            holderKey,
        ).getOrThrow()
        val presentation = fixture.defaultPresentation(holderAgent)

        val encryptedResponse = IsoMdocDcapiResponseBuilder.buildEncryptedResponse(
            credentialPresentation = presentation,
            isoMdocWalletRequest = fixture.walletRequest,
            holder = holderAgent,
        )

        fixture.verifier.validateAuthnResponse(
            input = IsoMdocResponse(DCAPIResponse(encryptedResponse)),
            externalId = STATE,
            expectedOrigin = ORIGIN,
        ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>()
            .acceptedDocuments().shouldNotBeEmpty()
    }

    test("encrypted Annex C response contains all requested documents") {
        val fixture = dcapiFixture(
            listOf(
                RequestedCredential.Mdoc(
                    ConstantIndex.AtomicAttribute2023,
                    MdocClaimReference(
                        ConstantIndex.AtomicAttribute2023,
                        ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME,
                    ),
                ),
                RequestedCredential.Mdoc(
                    SecondAtomicAttribute,
                    MdocClaimReference(SecondAtomicAttribute, SecondAtomicAttribute.CLAIM_FAMILY_NAME),
                ),
            )
        )
        val holderKey = EphemeralKeyWithoutCert()
        val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey))
        val issuer = IssuerAgent(
            keyMaterial = EphemeralKeyWithSelfSignedCert(),
            identifier = "https://issuer.example.com/".toUri(),
        )
        listOf(
            isoCredential(holderKey.publicKey),
            isoCredential(
                subjectPublicKey = holderKey.publicKey,
                scheme = SecondAtomicAttribute,
                elementIdentifier = SecondAtomicAttribute.CLAIM_FAMILY_NAME,
                elementValue = "Meier",
            ),
        ).forEach { credential ->
            holderAgent.storeForTest(
                issuer.issueCredential(credential).getOrThrow().toStoreCredentialInput(),
                holderKey,
            ).getOrThrow()
        }
        val presentation = fixture.defaultPresentation(holderAgent)

        val encryptedResponse = IsoMdocDcapiResponseBuilder.buildEncryptedResponse(
            credentialPresentation = presentation,
            isoMdocWalletRequest = fixture.walletRequest,
            holder = holderAgent,
        )

        fixture.verifier.validateAuthnResponse(
            input = IsoMdocResponse(DCAPIResponse(encryptedResponse)),
            externalId = STATE,
            expectedOrigin = ORIGIN,
        ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>().acceptedDocuments().shouldHaveSize(2)
    }

    test("Annex C holder creates presentation request") {
        val fixture = dcapiFixture()

        val presentationRequest = Iso180137AnnexCHolder(HolderAgent(EphemeralKeyWithoutCert()))
            .createPresentationRequest(fixture.walletRequest)
            .getOrThrow()

        presentationRequest.deviceRequest.docRequests.single().itemsRequest.value.docType shouldBe
                ConstantIndex.AtomicAttribute2023.isoDocType
    }

    test("Annex C holder finalizes encrypted response") {
        val fixture = dcapiFixture()
        val holderKey = EphemeralKeyWithoutCert()
        val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey))
        holderAgent.storeForTest(
            IssuerAgent(
                keyMaterial = EphemeralKeyWithSelfSignedCert(),
                identifier = "https://issuer.example.com/".toUri(),
            ).issueCredential(isoCredential(holderKey.publicKey))
                .getOrThrow()
                .toStoreCredentialInput(),
            holderKey,
        ).getOrThrow()
        val presentation = fixture.defaultPresentation(holderAgent)

        val encryptedResponse = Iso180137AnnexCHolder(
            holder = holderAgent,
        ).finalizeResponse(
            request = fixture.walletRequest,
            credentialPresentation = presentation,
        ).getOrThrow()

        fixture.verifier.validateAuthnResponse(
            input = IsoMdocResponse(DCAPIResponse(encryptedResponse)),
            externalId = STATE,
            expectedOrigin = ORIGIN,
        ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>()
            .acceptedDocuments().shouldNotBeEmpty()
    }

    test("DC API holder dispatches and finalizes Annex C requests") {
        val fixture = dcapiFixture()
        val holderKey = EphemeralKeyWithoutCert()
        val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey))
        holderAgent.storeForTest(
            IssuerAgent(
                keyMaterial = EphemeralKeyWithSelfSignedCert(),
                identifier = "https://issuer.example.com/".toUri(),
            ).issueCredential(isoCredential(holderKey.publicKey))
                .getOrThrow()
                .toStoreCredentialInput(),
            holderKey,
        ).getOrThrow()
        val dcApiHolder = DcApiHolder(
            holder = holderAgent,
        )

        val state = dcApiHolder.startAuthorizationResponsePreparation(fixture.walletRequest)
            .getOrThrow()
            .shouldBeInstanceOf<DcApiPreparationState.Iso180137AnnexC>()
        state.presentationRequest.shouldBeInstanceOf<CredentialPresentationRequest.IsoDeviceRetrieval>()
        val matchingResult = dcApiHolder.getMatchingCredentials(state).getOrThrow()
        matchingResult.shouldBeInstanceOf<IsoDeviceRetrievalMatchingResult<*>>()
        val presentation = matchingResult.toDefaultCredentialPresentation().getOrThrow()
        val response = dcApiHolder.finalizeAuthorizationResponse(
            state = state,
            credentialPresentation = presentation,
        ).getOrThrow().shouldBeInstanceOf<IsoMdocResponse>()

        fixture.verifier.validateAuthnResponse(
            input = response,
            externalId = STATE,
            expectedOrigin = ORIGIN,
        ).getOrThrow().shouldBeInstanceOf<Iso180137AnnexCWrapper>()
            .acceptedDocuments().shouldNotBeEmpty()
    }

    test("DC API holder reports the reader of an Annex C request with reader authentication only") {
        val fixture = dcapiFixture()
        val holderKey = EphemeralKeyWithoutCert()

        DcApiHolder(holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey)))
            .startAuthorizationResponsePreparation(fixture.walletRequest, testPresentationPolicy).getOrThrow().apply {
                validationReport.apply {
                    // registration certificates are required by default
                    decision shouldBe ValidationDecision.REJECTED
                    checks.shouldBeInstanceOf<RelyingPartyChecks>().apply {
                        requestData shouldBe CheckOutcome.Passed
                        registration.shouldBeInstanceOf<CheckOutcome.Failed>().throwable
                            .shouldBeInstanceOf<MissingRegistrationCertificateException>()
                    }
                    children.first().checks.shouldBeInstanceOf<AccessCertificateChecks>().signature shouldBe
                            CheckOutcome.Passed
                }
                relyingParty.shouldNotBeNull().report shouldBe validationReport
                preparationState.shouldBeInstanceOf<DcApiPreparationState.Iso180137AnnexC>()
            }
    }

    test("DC API holder accepts the reader of an Annex C request without registration certificates if allowed") {
        val fixture = dcapiFixture()
        val holderKey = EphemeralKeyWithoutCert()
        val policy = testPresentationPolicy.copy(registration = RegistrationPolicy.ValidateIfPresent)

        DcApiHolder(holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey)))
            .startAuthorizationResponsePreparation(fixture.walletRequest, policy).getOrThrow().apply {
                validationReport.apply {
                    decision shouldBe ValidationDecision.ACCEPTED
                    checks.shouldBeInstanceOf<RelyingPartyChecks>().registration shouldBe CheckOutcome.NotApplicable
                }
                // the reader certificate of the verifier is no WRPAC
                relyingParty.shouldNotBeNull().relyingParty.shouldNotBeNull().identifier.shouldBeNull()
            }
    }

    test("DC API holder reports an Annex C request without reader authentication as unsigned") {
        val fixture = dcapiFixture()
        val holderKey = EphemeralKeyWithoutCert()
        val deviceRequest = fixture.walletRequest.parameters.isoMdocRequest.deviceRequest
        val unauthenticated = deviceRequest.copy(
            readerAuthAll = null,
            docRequests = deviceRequest.docRequests.map { it.copy(readerAuth = null) }.toTypedArray(),
        )
        val request = fixture.walletRequest.copy(
            parameters = RequestParametersFrom.IsoMdocDcApi.IsoMdocRequestWrapper(
                fixture.walletRequest.parameters.isoMdocRequest.copy(deviceRequest = unauthenticated)
            )
        )

        DcApiHolder(holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey)))
            .startAuthorizationResponsePreparation(request, testPresentationPolicy).getOrThrow().apply {
                validationReport.apply {
                    decision shouldBe ValidationDecision.REJECTED
                    checks.shouldBeInstanceOf<RelyingPartyChecks>().requestData
                        .shouldBeInstanceOf<CheckOutcome.Failed>().throwable
                        .shouldBeInstanceOf<UnsupportedWrpRequestException>()
                    children.first().checks.shouldBeInstanceOf<AccessCertificateChecks>().signature shouldBe
                            CheckOutcome.NotApplicable
                }
                relyingParty.shouldNotBeNull().report shouldBe validationReport
                preparationState.shouldBeInstanceOf<DcApiPreparationState.Iso180137AnnexC>()
            }
    }

    test("DC API holder reports the relying party of an Annex C request with a registration certificate") {
        val fixture = dcapiFixture(euWrprc = "not a registration certificate".encodeToByteArray())
        val holderKey = EphemeralKeyWithoutCert()

        DcApiHolder(holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey)))
            .startAuthorizationResponsePreparation(fixture.walletRequest, testPresentationPolicy).getOrThrow().apply {
                validationReport.apply {
                    decision shouldBe ValidationDecision.REJECTED
                    checks.shouldBeInstanceOf<RelyingPartyChecks>().registration
                        .shouldBeInstanceOf<CheckOutcome.Failed>()
                }
                // an Annex C request has no request object, so its report is the one of its relying party
                relyingParty.shouldNotBeNull().apply {
                    report shouldBe validationReport
                    untrustedRegistrations.shouldBeEmpty()
                }
                // the wallet may continue after the user decided to
                preparationState.shouldBeInstanceOf<DcApiPreparationState.Iso180137AnnexC>()
            }
    }

    test("DC API holder reports an Annex C request with a registration certificate but no reader authentication") {
        val fixture = dcapiFixture(euWrprc = "a registration certificate".encodeToByteArray())
        val holderKey = EphemeralKeyWithoutCert()
        val deviceRequest = fixture.walletRequest.parameters.isoMdocRequest.deviceRequest
        val unauthenticated = deviceRequest.copy(
            readerAuthAll = null,
            docRequests = deviceRequest.docRequests.map { it.copy(readerAuth = null) }.toTypedArray(),
        )
        val request = fixture.walletRequest.copy(
            parameters = RequestParametersFrom.IsoMdocDcApi.IsoMdocRequestWrapper(
                fixture.walletRequest.parameters.isoMdocRequest.copy(deviceRequest = unauthenticated)
            )
        )

        DcApiHolder(holder = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKey)))
            .startAuthorizationResponsePreparation(request, testPresentationPolicy).getOrThrow().apply {
                validationReport.apply {
                    decision shouldBe ValidationDecision.REJECTED
                    checks.shouldBeInstanceOf<RelyingPartyChecks>().requestData
                        .shouldBeInstanceOf<CheckOutcome.Failed>().throwable
                        .shouldBeInstanceOf<UnsupportedWrpRequestException>()
                    // unsigned, not forged
                    children.first().checks.shouldBeInstanceOf<AccessCertificateChecks>().signature shouldBe
                            CheckOutcome.NotApplicable
                }
                preparationState.shouldBeInstanceOf<DcApiPreparationState.Iso180137AnnexC>()
            }
    }
}

private suspend fun dcapiFixture(
    requestedCredentials: List<RequestedCredential> = listOf(
        RequestedCredential.Mdoc(
            ConstantIndex.AtomicAttribute2023,
            MdocClaimReference(ConstantIndex.AtomicAttribute2023, ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME),
        )
    ),
    euWrprc: ByteArray? = null,
): DcapiFixture {
    val ephemeralKeyStore = DefaultMapStore<String, String>()
    val verifier = DcApiVerifier(
        // with a certificate, so that the verifier signs the reader authentication of its requests
        keyMaterial = EphemeralKeyWithSelfSignedCert(),
        clientIdScheme = ClientIdScheme.PreRegistered(
            clientId = "dc-api-rp",
            redirectUri = "https://verifier.example.com/callback",
        ),
        ephemeralEncryptionKeyService = EphemeralEncryptionKeyService(ephemeralKeyStore),
        presentationPolicy = testPresentationPolicy,
    )
    val presentationRequestBuilder = CredentialPresentationRequestBuilder(requestedCredentials)
    val isoRequest = verifier.createAuthnRequest(
        DcApiRequestOptions(
            presentationRequest = DcApiPresentationRequest.Raw(
                presentationRequestBuilder.toIsoDeviceRetrievalRequest()
            ),
            responseMode = OpenIdConstants.ResponseMode.DcApi,
            expectedOrigins = listOf(ORIGIN),
            state = STATE,
            registrationCertificate = euWrprc?.let { RelyingPartyRegistrationCertificate(cwt = it) },
        ),
        DcApiCreationOptions.Iso180137AnnexC,
    ).getOrThrow().digital.requests.single()
        .shouldBeInstanceOf<DigitalCredentialGetRequest.IsoMdoc>().data
    return DcapiFixture(
        verifier = verifier,
        verifierKeyPem = ephemeralKeyStore.get(STATE) ?: error("No ephemeral encryption key stored for $STATE"),
        presentationRequestBuilder = presentationRequestBuilder,
        walletRequest = RequestParametersFrom.IsoMdocDcApi(
            parameters = RequestParametersFrom.IsoMdocDcApi.IsoMdocRequestWrapper(isoRequest),
            jsonString = joseCompliantSerializer.encodeToString(isoRequest),
            callingOrigin = ORIGIN,
            credentialIds = null,
        )
    )
}

/** What [holder] presents for the request of [DcapiFixture.presentationRequestBuilder] without asking the user. */
private suspend fun DcapiFixture.defaultPresentation(holder: Holder) = holder
    .matchPresentationRequestAgainstCredentialStore(presentationRequestBuilder.toIsoDeviceRetrievalRequest())
    .getOrThrow()
    .toDefaultCredentialPresentation().getOrThrow() as CredentialPresentation.IsoDeviceRetrievalPresentation

private fun isoCredential(
    subjectPublicKey: PublicKey,
    scheme: IsoMdocCredentialScheme = ConstantIndex.AtomicAttribute2023,
    elementIdentifier: String = ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME,
    elementValue: String = "Susanne",
) =
    CredentialToBeIssued.Iso(
        issuerSignedItems = listOf(
            IssuerSignedItem(
                digestId = 0U,
                random = Random.nextBytes(16),
                elementIdentifier = elementIdentifier,
                elementValue = ElementValue.text(elementValue),
            )
        ),
        expiration = Clock.System.now() + 10.minutes,
        scheme = scheme,
        subjectPublicKey = subjectPublicKey,
        userInfo = OidcUserInfoExtended.fromOidcUserInfo(OidcUserInfo("subject")).getOrThrow(),
    )

private object SecondAtomicAttribute : IsoMdocCredentialScheme {
    const val CLAIM_FAMILY_NAME = "family_name"

    override val isoNamespace: String = "at.a-sit.wallet.atomic-attribute-2025"
    override val isoDocType: String = "at.a-sit.wallet.atomic-attribute-2025.iso"
    override val claimDescriptions: Set<ClaimDescription> =
        setOf(ClaimDescription(OpenId4VciClaimsPathPointer(CLAIM_FAMILY_NAME)))
}

private data class DcapiFixture(
    val verifier: DcApiVerifier,
    /** The ephemeral encryption key the verifier created for the request under [STATE], PKCS#8 PEM encoded. */
    val verifierKeyPem: String,
    val presentationRequestBuilder: CredentialPresentationRequestBuilder,
    val walletRequest: RequestParametersFrom.IsoMdocDcApi,
)

private val hpke = HPKE(
    HPKE.KEM.DHKEM_P256_HKDF_SHA256,
    HPKE.KDF.HKDF_SHA256,
    HPKE.AEAD.AES_128_GCM,
)

private const val ORIGIN = "https://verifier.example.com"
private const val STATE = "state"
