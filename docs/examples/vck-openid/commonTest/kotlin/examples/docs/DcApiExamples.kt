package examples.docs

import at.asitplus.dcapi.request.ExchangeProtocolIdentifier
import at.asitplus.dcapi.request.verifier.CredentialRequestOptions
import at.asitplus.dcapi.request.verifier.decodeDigitalCredentialRequestOptions
import at.asitplus.dcapi.request.verifier.toRequestParametersFrom
import at.asitplus.dcapi.toAndroidDcApiResponseJson
import at.asitplus.dcapi.toIosIsoMdocResponseBytes
import at.asitplus.iso.UseCase
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.wallet.eupid.EU_PID_DOCTYPE
import at.asitplus.wallet.eupid.EuPidDataElements
import at.asitplus.wallet.lib.ClaimSelection
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.RequestedCredentialSet
import at.asitplus.wallet.lib.RequestedPresentation
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.MdocClaimReference
import at.asitplus.wallet.lib.openid.ClientIdScheme
import at.asitplus.wallet.lib.openid.CredentialPresentationRequestBuilder
import at.asitplus.wallet.lib.openid.DcApiCreationOptions
import at.asitplus.wallet.lib.openid.DcApiHolder
import at.asitplus.wallet.lib.openid.DcApiPresentationRequest
import at.asitplus.wallet.lib.openid.DcApiRequestOptions
import at.asitplus.wallet.lib.openid.DcApiVerifier
import at.asitplus.wallet.lib.openid.DummyCredentialDataProvider
import at.asitplus.wallet.lib.openid.Iso180137AnnexCWrapper
import at.asitplus.wallet.lib.openid.RelyingPartyRegistrationCertificate
import at.asitplus.wallet.lib.openid.calcDcApiId
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.RegistrationPolicy
import at.asitplus.wallet.lib.validation.RelyingPartyValidator
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.mdl.MDL_DOCTYPE
import at.asitplus.wallet.mdl.MDL_NAMESPACE
import at.asitplus.wallet.mdl.MobileDrivingLicenceDataElements
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.serialization.encodeToString

/** What the platform's matcher returned for the request the user chose. */
data class PlatformSelection(
    val protocol: String,
    val credentialIds: List<String>,
    val callingOrigin: String,
    val callingPackageName: String?,
)

/** The response of a wallet, as handed to the platform: on Android as JSON, on iOS as bytes. */
class DcApiWalletResponse(val androidResponseJson: String, val iosResponseBytes: ByteArray)

/** A wallet answering a request over the Digital Credentials API, as the platform hands it over. */
class DcApiWallet(
    private val holderAgent: HolderAgent,
    private val relyingPartyValidator: RelyingPartyValidator,
    private val relyingPartyPolicy: ValidationPolicy,
    private val platformSelection: PlatformSelection,
) {
    /** Stands for the screen where the user consents: here to the default submission of the matches. */
    private fun consentedSelection(preparation: Any, matches: Any) = null

    suspend fun respond(requestOptionsJson: String): DcApiWalletResponse {
        // --8<-- [start:dcapi-wallet]
        val options = requestOptionsJson.decodeDigitalCredentialRequestOptions()
    /* (1)! */val request = options.toRequestParametersFrom(
            selectedProtocol = platformSelection.protocol,
            credentialIds = platformSelection.credentialIds,
            callingOrigin = platformSelection.callingOrigin,
            callingPackageName = platformSelection.callingPackageName,
        )

        val dcApiHolder = DcApiHolder(
            holder = holderAgent,
            relyingPartyValidator = relyingPartyValidator,
        )
    /* (2)! */val validation = dcApiHolder.startAuthorizationResponsePreparation(request, relyingPartyPolicy).getOrThrow()
        val preparation = validation.preparationState
        val matches = dcApiHolder.getMatchingCredentials(preparation).getOrThrow()
        val selectedPresentation = consentedSelection(preparation, matches)

    /* (3)! */val response = dcApiHolder.finalizeAuthorizationResponse(preparation, selectedPresentation).getOrThrow()

        val androidResponseJson = response.toAndroidDcApiResponseJson()
    /* (4)! */val iosResponseBytes = response.toIosIsoMdocResponseBytes()
        // --8<-- [end:dcapi-wallet]
        return DcApiWalletResponse(androidResponseJson, iosResponseBytes)
    }
}

/** A relying party in the browser, with its access certificate (WRPAC) and registration certificate (WRPRC). */
class DcApiRelyingParty(
    private val wrpacKeyMaterial: KeyMaterial,
    private val wrpacChain: CertificateChain,
    private val wrprcJwt: String,
    private val wrprcCwt: ByteArray,
    private val credentialValidator: CredentialValidator,
) {
    /** Creates the request for the browser, see the KDoc of [DcApiVerifier.createAuthnRequest]. */
    suspend fun browserRequest(): CredentialRequestOptions {
        // --8<-- [start:dcapi-verifier-request]
    /* (1)! */val mdl = RequestedCredential.Mdoc(
            MDL_DOCTYPE,
            ClaimSelection.Alternatives(
                setOf(MdocClaimReference(MDL_NAMESPACE, MobileDrivingLicenceDataElements.AGE_OVER_18)),
                setOf(MdocClaimReference(MDL_NAMESPACE, MobileDrivingLicenceDataElements.BIRTH_DATE)),
            ),
        )
        val pid = RequestedCredential.Mdoc(
            EU_PID_DOCTYPE,
            MdocClaimReference(EU_PID_DOCTYPE, EuPidDataElements.GIVEN_NAME),
            MdocClaimReference(EU_PID_DOCTYPE, EuPidDataElements.FAMILY_NAME),
        )
        val requestOptions = DcApiRequestOptions(
            RequestedPresentation(
                RequestedCredentialSet(
                    options = listOf(setOf(mdl)),
                /* (2)! */purposeHints = mapOf(UseCase.PURPOSE_CONTROLLER_ISO to UseCase.PURPOSE_AGE_VERIFICATION),
                ),
            /* (3)! */RequestedCredentialSet.optional(setOf(pid)),
            ),
            expectedOrigins = listOf("https://verifier.example"),
        /* (4)! */registrationCertificate = RelyingPartyRegistrationCertificate(jwt = wrprcJwt, cwt = wrprcCwt),
        )
        val dcApiVerifier = DcApiVerifier(
            keyMaterial = wrpacKeyMaterial,
            clientIdScheme = ClientIdScheme.CertificateHash(wrpacChain, "https://verifier.example/callback"),
            credentialValidator = credentialValidator,
        )
        val browserRequest = dcApiVerifier.createAuthnRequest(
            requestOptions,
        /* (5)! */DcApiCreationOptions.OpenId4VpSigned,
            DcApiCreationOptions.Iso180137AnnexC,
        ).getOrThrow()
        // --8<-- [end:dcapi-verifier-request]
        return browserRequest
    }
}

/** Validates the browser's response to the request with [requestOptions], as the relying party's backend does. */
suspend fun validateBrowserResponse(
    dcApiVerifier: DcApiVerifier,
    requestOptions: DcApiRequestOptions,
    browserResponseJson: String,
) = run {
    // --8<-- [start:dcapi-verifier-response]
    val result = dcApiVerifier.validateAuthnResponse(
        input = browserResponseJson,
        externalId = requestOptions.state,
        expectedOrigin = "https://verifier.example",
    ).getOrThrow()
    // --8<-- [end:dcapi-verifier-response]
    result
}

val DcApiExamples by testSuite {

    test("the relying party offers both exchange protocols in one browser call") {
        val wrpacKeyMaterial = EphemeralKeyWithSelfSignedCert()
        val relyingParty = DcApiRelyingParty(
            wrpacKeyMaterial = wrpacKeyMaterial,
            wrpacChain = listOf(wrpacKeyMaterial.getCertificate()!!),
            wrprcJwt = "eyJhbGciOiJFUzI1NiJ9.e30.c2lnbmF0dXJl",
            wrprcCwt = byteArrayOf(0xD2.toByte(), 0x84.toByte(), 0x40, 0xA0.toByte(), 0xF6.toByte(), 0x40),
            credentialValidator = CredentialValidator(),
        )

        val browserRequest = relyingParty.browserRequest()

        browserRequest.digital.requests.map { it.protocol }.shouldHaveSize(2).last() shouldBe
                ExchangeProtocolIdentifier(ExchangeProtocolIdentifier.ORG_ISO_MDOC)
    }

    test("a wallet answers an Annex C request, and the verifier validates the answer") {
        val wallet = WalletFixture()
        val stored = DummyCredentialDataProvider.issueAndStoreIsoMdoc(wallet.holderAgent, wallet.holderKeyMaterial)
        val dcApiVerifier = DcApiVerifier(
            keyMaterial = EphemeralKeyWithoutCert(),
            clientIdScheme = ClientIdScheme.PreRegistered("verifier", "https://verifier.example/callback"),
            presentationPolicy = integrityOnlyPolicy,
        )
        val requestOptions = DcApiRequestOptions(
            presentationRequest = DcApiPresentationRequest.Raw(
                CredentialPresentationRequestBuilder(
                    RequestedCredential.Mdoc(AtomicAttribute2023, MdocClaimReference(AtomicAttribute2023, CLAIM_GIVEN_NAME))
                ).toDCQLRequest()
            ),
            expectedOrigins = listOf("https://verifier.example"),
        )
        val browserRequest = dcApiVerifier.createAuthnRequest(requestOptions, DcApiCreationOptions.Iso180137AnnexC)
            .getOrThrow()
        val dcApiWallet = DcApiWallet(
            holderAgent = wallet.holderAgent,
            relyingPartyValidator = RelyingPartyValidator(),
            // The relying party has no registration certificate (WRPRC)
            relyingPartyPolicy = integrityOnlyPolicy.copy(registration = RegistrationPolicy.ValidateIfPresent),
            platformSelection = PlatformSelection(
                protocol = ExchangeProtocolIdentifier.ORG_ISO_MDOC,
                credentialIds = listOf(stored.calcDcApiId()),
                callingOrigin = "https://verifier.example",
                callingPackageName = null,
            ),
        )
        val walletResponse = dcApiWallet.respond(joseCompliantSerializer.encodeToString(browserRequest.digital))

        val result = validateBrowserResponse(dcApiVerifier, requestOptions, walletResponse.androidResponseJson)

        result.shouldBeInstanceOf<Iso180137AnnexCWrapper>().validationReport.decision shouldBe ValidationDecision.ACCEPTED
        walletResponse.iosResponseBytes.isNotEmpty() shouldBe true
    }
}
