package examples.docs

import at.asitplus.etsi.ListOfTrustedEntities
import at.asitplus.wallet.eupidsdjwt.EU_PID_SD_JWT_VCT
import at.asitplus.wallet.lib.PreparedHttpResponse
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.validation.StatusListTokenResolver
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.data.StatusListToken
import at.asitplus.wallet.lib.data.rfc3986.UniformResourceIdentifier
import at.asitplus.wallet.lib.etsi.LoTEFilterService
import at.asitplus.wallet.lib.etsi.LoteProfile
import at.asitplus.wallet.lib.openid.AuthnResponseResult
import at.asitplus.wallet.lib.openid.ClientIdScheme
import at.asitplus.wallet.lib.openid.CreatedRequest
import at.asitplus.wallet.lib.openid.CreationOptions
import at.asitplus.wallet.lib.openid.CredentialPresentationRequestBuilder
import at.asitplus.wallet.lib.openid.OpenId4VpRequestOptions
import at.asitplus.wallet.lib.openid.OpenId4VpVerifier
import at.asitplus.wallet.lib.openid.directPostHttpResponse
import at.asitplus.wallet.lib.validation.CredentialTrustScopes
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.StatusValidator
import at.asitplus.wallet.lib.validation.ValidatedPresentation
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationReport
import at.asitplus.wallet.lib.validation.credentialTrustScope
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldStartWith
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.http.HttpStatusCode

/**
 * A relying party that trusts the PID providers of [pidProviderLists]. What it shows its user ends up in [shown], the
 * reports of rejected responses in [rejections].
 */
class RelyingParty(
    private val verifierKeyMaterial: KeyMaterial,
    private val pidProviderLists: suspend () -> Collection<ListOfTrustedEntities>,
    private val statusLists: StatusListTokenResolver,
) {
    private val loteFilterService = LoTEFilterService()
    val shown = mutableListOf<Any>()
    val rejections = mutableListOf<ValidationReport>()

    /** Stands for the lists of the application, whose signatures it has verified. */
    private suspend fun authenticatedPidProviderLists() = pidProviderLists()

    /** Stands for the HTTP request of the application that fetches a status list token. */
    private suspend fun fetchStatusListToken(uri: UniformResourceIdentifier): StatusListToken = statusLists(uri)

    // --8<-- [start:oid4vp-verifier-setup]
    val credentialValidator = CredentialValidator(
        trustAnchors = CredentialTrustScopes(
        /* (1)! */loteFilterService.credentialTrustScope(
                credentialIdentifiers = setOf(EU_PID_SD_JWT_VCT),
                profile = LoteProfile.PID,
                source = "PID providers",
                lists = { authenticatedPidProviderLists() },
            ),
        ),
    /* (2)! */statusValidator = StatusValidator(StatusListTokenResolver { uri -> fetchStatusListToken(uri) }),
    )
    val verifier = OpenId4VpVerifier(
        keyMaterial = verifierKeyMaterial,
        clientIdScheme = ClientIdScheme.RedirectUri("https://rp.example/callback"),
        credentialValidator = credentialValidator,
    )
    // --8<-- [end:oid4vp-verifier-setup]

    suspend fun requestPid(): CreatedRequest {
        // --8<-- [start:oid4vp-verifier-request]
        val request = verifier.createAuthnRequest(
            requestOptions = OpenId4VpRequestOptions(
                presentationRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.SdJwt(
                        EU_PID_SD_JWT_VCT,
                        JsonClaimReference("given_name"),
                        JsonClaimReference("family_name"),
                    )
            /* (1)! */).toDCQLRequest(),
            ),
        /* (2)! */creationOptions = CreationOptions.Query("openid4vp://authorize"),
        ).getOrThrow()
        // --8<-- [end:oid4vp-verifier-request]
        return request
    }

    private fun badRequest(cause: Throwable) = PreparedHttpResponse(HttpStatusCode.BadRequest)
        .also { shown.add(cause) }

    private fun show(presentations: List<ValidatedPresentation>) {
        shown.add(presentations)
    }

    private fun showWhy(report: ValidationReport) {
        rejections.add(report)
    }

    private fun showError(error: Any) {
        shown.add(error)
    }

    /** Validates the wallet's response, and returns the answer to the wallet's POST. */
    suspend fun receive(walletRedirectUrlOrDirectPostBody: String, freshSecret: String): PreparedHttpResponse {
        // --8<-- [start:oid4vp-verifier-response]
        val response = verifier.validateAuthnResponse(walletRedirectUrlOrDirectPostBody).getOrElse {
        /* (1)! */return badRequest(it)
        }
        when (response) {
        /* (2)! */is AuthnResponseResult.Success -> if (response.validationReport.decision == ValidationDecision.ACCEPTED) {
                show(response.presentationValidations.values.flatten().mapNotNull { it.presentation })
            } else showWhy(response.validationReport)
        /* (3)! */is AuthnResponseResult.Error -> showError(response.error)
        }
    /* (4)! */return directPostHttpResponse(redirectUri = "https://rp.example/result#response_code=$freshSecret")
        // --8<-- [end:oid4vp-verifier-response]
    }
}

/** A relying party whose PID provider lists have no entries yet. */
private fun relyingParty() = RelyingParty(
    verifierKeyMaterial = EphemeralKeyWithoutCert(),
    pidProviderLists = { emptyList() },
    statusLists = { error("The examples' credentials reference no status list") },
)

val OpenId4VpVerifierExamples by testSuite {

    test("the request asks a wallet for the given and family name of a PID") {
        val relyingParty = relyingParty()

        val request = relyingParty.requestPid()

        request.url.apply {
            shouldStartWith("openid4vp://authorize?")
            shouldContain("dcql_query")
            shouldContain(EU_PID_SD_JWT_VCT.replace(":", "%3A"))
        }
    }

    test("without trust anchors for its type, a presentation is rejected, and the wallet's POST still answered") {
        val relyingParty = relyingParty()
        val wallet = WalletFixture().storeSdJwt()
        val request = relyingParty.verifier.createAuthnRequest(
            OpenId4VpRequestOptions(
                presentationRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.SdJwt(AtomicAttribute2023, JsonClaimReference(CLAIM_GIVEN_NAME))
                ).toDCQLRequest(),
            ),
            CreationOptions.Query("https://wallet.example/authorize"),
        ).getOrThrow()
        val walletResponse = wallet.respond(request.url)

        val answer = relyingParty.receive(walletResponse, freshSecret = "secret")

        answer.status shouldBe HttpStatusCode.OK
        relyingParty.rejections.shouldHaveSize(1).single().decision shouldBe ValidationDecision.REJECTED
        relyingParty.shown.shouldBeEmpty()
    }

    test("a response that can't be processed is answered with 400") {
        val relyingParty = relyingParty()

        val answer = relyingParty.receive("https://rp.example/callback?state=unknown", freshSecret = "secret")

        answer.status shouldBe HttpStatusCode.BadRequest
        relyingParty.shown.single().shouldBeInstanceOf<Throwable>()
    }
}
