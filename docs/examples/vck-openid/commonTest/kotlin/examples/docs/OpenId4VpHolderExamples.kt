package examples.docs

import at.asitplus.wallet.lib.HttpExchange
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Holder
import at.asitplus.wallet.lib.agent.TrustedCertificates
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023.CLAIM_GIVEN_NAME
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.openid.AuthenticationResponseResult
import at.asitplus.wallet.lib.openid.AuthnResponseResult
import at.asitplus.wallet.lib.openid.ClientIdScheme
import at.asitplus.wallet.lib.openid.CreationOptions
import at.asitplus.wallet.lib.openid.CredentialPresentationRequestBuilder
import at.asitplus.wallet.lib.openid.OpenId4VpHolder
import at.asitplus.wallet.lib.openid.OpenId4VpProtocolClient
import at.asitplus.wallet.lib.openid.OpenId4VpRequestOptions
import at.asitplus.wallet.lib.openid.OpenId4VpVerifier
import at.asitplus.wallet.lib.validation.RelyingPartyTrustAnchors
import at.asitplus.wallet.lib.validation.RelyingPartyValidator
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.firstRejection
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlin.time.Duration.Companion.minutes

/**
 * A wallet that presents with its own HTTP client ([runner]). Its user continues after a rejected request if
 * [userContinues]; the URLs it opens end up in [opened], the rejections it shows in [rejections].
 */
class ProtocolClientWallet(
    private val holderAgent: Holder,
    private val wrpacAnchors: TrustedCertificates,
    private val wrprcAnchors: TrustedCertificates,
    private val runner: ExchangeRunner,
    private val userContinues: Boolean,
) {
    val opened = mutableListOf<String>()
    val rejections = mutableListOf<Throwable?>()

    private suspend fun <T> execute(exchange: HttpExchange<T>): T = runner.execute(exchange)

    private fun showRejection(cause: Throwable?, untrustedRegistrations: Any?) {
        rejections.add(cause)
    }

    private fun userDecidesToContinue() = userContinues

    private fun openBrowser(url: String) {
        opened.add(url)
    }

    private fun returnToBrowserDcApi(response: AuthenticationResponseResult.DcApi): Nothing =
        error("Not a request over the Digital Credentials API: $response")

    suspend fun present(requestUrlFromQrOrDeepLink: String) {
        // --8<-- [start:oid4vp-wallet-protocol-client]
        val holder = OpenId4VpHolder(
            holder = holderAgent,
            relyingPartyValidator = RelyingPartyValidator(
                RelyingPartyTrustAnchors(accessCertificates = wrpacAnchors, registrationCertificates = wrprcAnchors),
            ),
        )
        val client = OpenId4VpProtocolClient(holder)

    /* (1)! */val relyingPartyPolicy = ValidationPolicy(
            trust = TrustPolicy.RequireAuthorizedSigner,
            status = StatusPolicy.ValidateIfPresent(signerTrust = TrustPolicy.RequireAuthorizedSigner),
            timeLeeway = 5.minutes,
            requireTimeliness = true,
        )
    /* (2)! */val validation = execute(client.prepareAuthorizationResponse(requestUrlFromQrOrDeepLink, relyingPartyPolicy))
        if (validation.validationReport.decision == ValidationDecision.REJECTED) {
        /* (3)! */showRejection(validation.validationReport.firstRejection(), validation.relyingParty?.untrustedRegistrations)
            if (!userDecidesToContinue()) return
        }
        val preparation = validation.preparationState
        val matches = holder.getMatchingCredentials(preparation).getOrThrow()

    /* (4)! */when (val response = holder.finalizeAuthorizationResponse(preparation).getOrThrow()) {
            is AuthenticationResponseResult.Redirect -> openBrowser(response.url)
        /* (5)! */is AuthenticationResponseResult.Post -> execute(client.sendAuthorizationResponse(response))
                ?.let { openBrowser(it) }
            is AuthenticationResponseResult.DcApi -> returnToBrowserDcApi(response)
        }
        // --8<-- [end:oid4vp-wallet-protocol-client]
    }
}

/** A verifier without trust anchors, which checks the integrity of a presentation only. */
private val verifier = OpenId4VpVerifier(
    keyMaterial = EphemeralKeyWithoutCert(),
    clientIdScheme = ClientIdScheme.RedirectUri("https://verifier.example/callback"),
    presentationPolicy = integrityOnlyPolicy,
)

/** A request for the given name, passed by value, so that preparing the response sends no HTTP request. */
private suspend fun givenNameRequest() = verifier.createAuthnRequest(
    OpenId4VpRequestOptions(
        presentationRequest = CredentialPresentationRequestBuilder(
            RequestedCredential.SdJwt(AtomicAttribute2023, JsonClaimReference(CLAIM_GIVEN_NAME))
        ).toDCQLRequest(),
    ),
    CreationOptions.Query("https://wallet.example/authorize"),
).getOrThrow().url

private suspend fun wallet(userContinues: Boolean) = ProtocolClientWallet(
    holderAgent = WalletFixture().storeSdJwt().holderAgent,
    wrpacAnchors = { emptySet() },
    wrprcAnchors = { emptySet() },
    runner = ExchangeRunner { error("The request is passed by value: there is nothing to fetch") },
    userContinues = userContinues,
)

val OpenId4VpHolderExamples by testSuite {

    test("the wallet presents to a relying party whose request passes the policy") {
        val wallet = wallet(userContinues = false)

        wallet.present(givenNameRequest())

        wallet.rejections.shouldBeEmpty()
        verifier.validateAuthnResponse(wallet.opened.single()).getOrThrow()
            .shouldBeInstanceOf<AuthnResponseResult.Success>().validationReport.decision shouldBe
                ValidationDecision.ACCEPTED
    }
}
