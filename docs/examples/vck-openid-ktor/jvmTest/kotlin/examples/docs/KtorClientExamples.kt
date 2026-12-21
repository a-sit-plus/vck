package examples.docs

import at.asitplus.KmmResult
import at.asitplus.openid.CredentialOffer
import at.asitplus.signum.indispensable.josef.JsonWebToken
import at.asitplus.signum.indispensable.josef.JwsCompactTyped
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.wallet.lib.RequestedCredential
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.TrustedCertificates
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.data.JsonClaimReference
import at.asitplus.wallet.lib.ktor.openid.CredentialIssuanceResult
import at.asitplus.wallet.lib.ktor.openid.OpenId4VciKtorClient
import at.asitplus.wallet.lib.ktor.openid.OpenId4VpKtorHolder
import at.asitplus.wallet.lib.ktor.openid.ProvisioningContext
import at.asitplus.wallet.lib.ktor.openid.TestUtils.dummyUser
import at.asitplus.wallet.lib.ktor.openid.setup
import at.asitplus.wallet.lib.oauth2.ClientAttestation
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.oauth2.OAuth2ProtocolClient
import at.asitplus.wallet.lib.oidvci.BuildClientAttestationJwt
import at.asitplus.wallet.lib.oidvci.JwtProofCreator
import at.asitplus.wallet.lib.oidvci.OpenId4VciClient
import at.asitplus.wallet.lib.openid.AuthenticationResponseResult
import at.asitplus.wallet.lib.openid.AuthnResponseResult
import at.asitplus.wallet.lib.openid.ClientIdScheme
import at.asitplus.wallet.lib.openid.CreationOptions
import at.asitplus.wallet.lib.openid.CredentialPresentationRequestBuilder
import at.asitplus.wallet.lib.openid.OpenId4VpRequestOptions
import at.asitplus.wallet.lib.openid.OpenId4VpVerifier
import at.asitplus.wallet.lib.validation.IssuerMetadataValidator
import at.asitplus.wallet.lib.validation.RelyingPartyTrustAnchors
import at.asitplus.wallet.lib.validation.RelyingPartyValidator
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.ValidationReport
import at.asitplus.wallet.lib.validation.firstRejection
import at.asitplus.signum.indispensable.josef.ClientStatus
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.plugins.cookies.AcceptAllCookiesStorage
import io.ktor.client.plugins.cookies.CookiesStorage
import io.ktor.client.plugins.cookies.HttpCookies
import io.ktor.client.plugins.api.createClientPlugin
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.URLBuilder
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.buildJsonObject
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

/** Checks signatures and holder binding, but neither trust nor status: the examples have no trust anchors. */
private val integrityOnly = ValidationPolicy(
    trust = TrustPolicy.IntegrityOnly,
    status = StatusPolicy.Skip,
    timeLeeway = 5.minutes,
    requireTimeliness = true,
)

/** The clients of a wallet app, with its cookie storage; the setup is shown in the manual's HTTP Stacks guide. */
class KtorClients(
    private val persistentCookiesStorage: CookiesStorage,
    private val walletClientId: String,
    private val walletRedirectUrl: String,
    private val holderKeyMaterial: KeyMaterial,
    private val holderAgent: HolderAgent,
) {
    suspend fun loadOffer(credentialOfferUrl: String): CredentialOffer {
        // --8<-- [start:ktor-client-setup]
        val httpClient = HttpClient {
        /* (1)! */install(HttpCookies) { storage = persistentCookiesStorage }
        }
        val issuance = OpenId4VciKtorClient(
            httpClient = httpClient,
            oauth2Client = OAuth2Client(clientId = walletClientId, redirectUrl = walletRedirectUrl),
            vciClient = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(holderKeyMaterial, walletClientId))),
        )
        val presentation = OpenId4VpKtorHolder(httpClient = httpClient, holder = holderAgent)

    /* (2)! */val offer = issuance.loadCredentialOffer(credentialOfferUrl).getOrThrow()
        // --8<-- [end:ktor-client-setup]
        return offer
    }
}

/**
 * A wallet app that is issued credentials with Ktor. Its user accepts rejected credentials if [userAccepts]; the URLs
 * it opens in the browser end up in [opened].
 */
class KtorIssuanceWallet(
    private val httpClient: HttpClient,
    private val walletClientId: String,
    private val walletRedirectUrl: String,
    private val holderKeyMaterial: KeyMaterial,
    private val attestedKeyMaterial: KeyMaterial,
    private val holderAgent: HolderAgent,
    private val wrpacAnchors: TrustedCertificates,
    private val wrprcAnchors: TrustedCertificates,
    private val policy: ValidationPolicy,
    private val loadWalletInstanceAttestation:
    suspend (OAuth2ProtocolClient.LoadInstanceAttestationInput) -> KmmResult<JwsCompactTyped<JsonWebToken>>,
    private val userAccepts: (ValidationReport) -> Boolean,
) {
    val opened = mutableListOf<String>()
    private var provisioningContext: ProvisioningContext? = null

    private fun storeProvisioningContext(context: ProvisioningContext) {
        provisioningContext = context
    }

    private fun loadProvisioningContext() = checkNotNull(provisioningContext)

    private fun openBrowser(url: String) {
        opened.add(url)
    }

    // --8<-- [start:oid4vci-wallet-ktor]
    val client = OpenId4VciKtorClient(
    /* (1)! */httpClient = httpClient,
        oauth2Client = OAuth2Client(clientId = walletClientId, redirectUrl = walletRedirectUrl),
        vciClient = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(holderKeyMaterial, walletClientId))),
    /* (2)! */clientAttestation = ClientAttestation(attestedKeyMaterial) { loadWalletInstanceAttestation(it) },
    /* (3)! */issuerMetadataValidator = IssuerMetadataValidator(
            accessCertificates = wrpacAnchors,
            registrationCertificates = wrprcAnchors,
        ),
    )

    suspend fun receive(credentialOfferUrl: String) {
        val offer = client.loadCredentialOffer(credentialOfferUrl).getOrThrow()
    /* (4)! */val metadata = client.loadIssuerMetadata(offer.credentialIssuer, policy).getOrThrow()
        val credentials = client.parseCredentialMetadata(metadata).getOrThrow()
        val selectedCredential = credentials.first { it.credentialIdentifier in offer.configurationIds }

        when (val result = client.loadCredentialWithOfferReturningResult(offer, selectedCredential).getOrThrow()) {
            is CredentialIssuanceResult.OpenUrlForAuthnRequest -> {
            /* (5)! */storeProvisioningContext(result.context)
                openBrowser(result.url)
            }

            is CredentialIssuanceResult.Success -> store(result)
        }
    }

/* (6)! */suspend fun onBrowserRedirect(redirectUrl: String) =
        store(client.resumeWithAuthCode(redirectUrl, loadProvisioningContext()).getOrThrow())
    // --8<-- [end:oid4vci-wallet-ktor]

    // --8<-- [start:oid4vci-wallet-store]
    suspend fun store(result: CredentialIssuanceResult.Success) =
        result.prepareCredentialStorage(holderAgent, policy).getOrThrow().forEach { prepared ->
        /* (1)! */if (holderAgent.storeAccepted(prepared).getOrThrow().storedEntry == null) {
                if (prepared.validation.unacceptedCredential != null && userAccepts(prepared.validation.report))
                /* (2)! */holderAgent.storeAfterUserConsent(prepared).getOrThrow()
            }
        }
    // --8<-- [end:oid4vci-wallet-store]
}

/**
 * A wallet app that presents with Ktor. Its user continues after a rejected request if [userContinues]; the URLs it
 * opens end up in [opened], the rejections it shows in [rejections].
 */
class KtorPresentationWallet(
    private val httpClient: HttpClient,
    private val holderAgent: HolderAgent,
    private val wrpacAnchors: TrustedCertificates,
    private val wrprcAnchors: TrustedCertificates,
    private val userContinues: Boolean,
) {
    val opened = mutableListOf<String>()
    val rejections = mutableListOf<Throwable?>()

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
        // --8<-- [start:oid4vp-wallet-ktor]
        val wallet = OpenId4VpKtorHolder(
        /* (1)! */httpClient = httpClient,
            holder = holderAgent,
            relyingPartyValidator = RelyingPartyValidator(
                RelyingPartyTrustAnchors(accessCertificates = wrpacAnchors, registrationCertificates = wrprcAnchors),
            ),
        )

    /* (2)! */val relyingPartyPolicy = ValidationPolicy(
            trust = TrustPolicy.RequireAuthorizedSigner,
            status = StatusPolicy.ValidateIfPresent(signerTrust = TrustPolicy.RequireAuthorizedSigner),
            timeLeeway = 5.minutes,
            requireTimeliness = true,
        )
        val validation = wallet.startAuthorizationResponsePreparation(requestUrlFromQrOrDeepLink, relyingPartyPolicy)
            .getOrThrow()
        if (validation.validationReport.decision == ValidationDecision.REJECTED) {
        /* (3)! */showRejection(validation.validationReport.firstRejection(), validation.relyingParty?.untrustedRegistrations)
            if (!userDecidesToContinue()) return
        }
        val preparation = validation.preparationState
        val matches = wallet.getMatchingCredentials(preparation).getOrThrow()

    /* (4)! */when (val result = wallet.finalizeAuthorizationResponse(preparation).getOrThrow()) {
        /* (5)! */is OpenId4VpKtorHolder.AuthenticationSuccess -> result.redirectUri?.let { openBrowser(it) }
            is OpenId4VpKtorHolder.AuthenticationForward -> returnToBrowserDcApi(result.authenticationResponseResult)
        }
        // --8<-- [end:oid4vp-wallet-ktor]
    }
}

/**
 * A client of [engine] that asks the fixture's credential issuer for unsigned metadata only: its signed metadata
 * carry no registration certificate (`issuer_info`), so the wallet would reject them. Unsigned metadata are not
 * authenticated at all.
 */
private fun unsignedMetadataOnly(engine: MockEngine) = HttpClient(engine) {
    install(createClientPlugin("UnsignedMetadataOnly") {
        onRequest { request, _ ->
            if (request.url.buildString().endsWith("/.well-known/openid-credential-issuer")) {
                request.headers.remove(HttpHeaders.Accept)
                request.headers.append(HttpHeaders.Accept, ContentType.Application.Json.toString())
            }
        }
    })
}

/** An offer as the issuer shows it in a QR code, passed by value. */
private fun offerUrl(offer: CredentialOffer) = URLBuilder("openid-credential-offer://").apply {
    parameters.append("credential_offer", joseCompliantSerializer.encodeToString(offer))
}.buildString()

val KtorClientExamples by testSuite {

    test("the clients load an offer passed by value") {
        val holderKeyMaterial = EphemeralKeyWithoutCert()
        val clients = KtorClients(
            persistentCookiesStorage = AcceptAllCookiesStorage(),
            walletClientId = "https://wallet.example/app",
            walletRedirectUrl = "https://wallet.example/app/callback",
            holderKeyMaterial = holderKeyMaterial,
            holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial)),
        )
        val offer = CredentialOffer(credentialIssuer = "https://issuer.example.com", configurationIds = setOf("pid"))

        val loaded = clients.loadOffer(offerUrl(offer))

        loaded shouldBe offer
    }

    test("a wallet receives the credential of a pre-authorized offer and stores it") {
        val issuer = setup(AtomicAttribute2023, SD_JWT, mapOf(AtomicAttribute2023.CLAIM_GIVEN_NAME to "Susanne"))
        val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(issuer.credentialKeyMaterial))
        val wallet = KtorIssuanceWallet(
            httpClient = unsignedMetadataOnly(issuer.mockEngine),
            walletClientId = issuer.clientId,
            walletRedirectUrl = "${issuer.clientId}/callback",
            holderKeyMaterial = issuer.credentialKeyMaterial,
            attestedKeyMaterial = issuer.clientAuthKeyMaterial,
            holderAgent = holderAgent,
            wrpacAnchors = { emptySet() },
            wrprcAnchors = { emptySet() },
            policy = integrityOnly,
            loadWalletInstanceAttestation = {
                at.asitplus.catching {
                    BuildClientAttestationJwt(
                        issuer.walletProvider.signJwt,
                        clientId = issuer.clientId,
                        clientKey = issuer.clientAuthKeyMaterial.jsonWebKey,
                        clientStatus = ClientStatus(buildJsonObject { }, Clock.System.now().plus(5.minutes)),
                    )
                }
            },
            userAccepts = { false },
        )
        val offer = issuer.authorizationService.offerWithPreAuthnForUserForSchemes(
            user = dummyUser(),
            credentialIssuer = issuer.openId4VciServer.metadata.credentialIssuer,
            schemes = setOf(AtomicAttribute2023 to SD_JWT),
        )

        wallet.receive(offerUrl(offer))

        holderAgent.getCredentials().orEmpty().shouldHaveSize(1)
        wallet.opened.shouldBeEmpty()
    }

    test("a wallet presents with Ktor to a relying party whose request passes the policy") {
        val holderKeyMaterial = EphemeralKeyWithoutCert()
        val holderAgent = HolderAgent(holderKeyResolver = HolderKeyResolver.single(holderKeyMaterial))
        val issuer = setup(AtomicAttribute2023, SD_JWT, mapOf(AtomicAttribute2023.CLAIM_GIVEN_NAME to "Susanne"))
        KtorIssuanceWallet(
            httpClient = unsignedMetadataOnly(issuer.mockEngine),
            walletClientId = issuer.clientId,
            walletRedirectUrl = "${issuer.clientId}/callback",
            holderKeyMaterial = holderKeyMaterial,
            attestedKeyMaterial = issuer.clientAuthKeyMaterial,
            holderAgent = holderAgent,
            wrpacAnchors = { emptySet() },
            wrprcAnchors = { emptySet() },
            policy = integrityOnly,
            loadWalletInstanceAttestation = {
                at.asitplus.catching {
                    BuildClientAttestationJwt(
                        issuer.walletProvider.signJwt,
                        clientId = issuer.clientId,
                        clientKey = issuer.clientAuthKeyMaterial.jsonWebKey,
                        clientStatus = ClientStatus(buildJsonObject { }, Clock.System.now().plus(5.minutes)),
                    )
                }
            },
            userAccepts = { false },
        ).receive(
            offerUrl(
                issuer.authorizationService.offerWithPreAuthnForUserForSchemes(
                    user = dummyUser(),
                    credentialIssuer = issuer.openId4VciServer.metadata.credentialIssuer,
                    schemes = setOf(AtomicAttribute2023 to SD_JWT),
                )
            )
        )
        val verifier = OpenId4VpVerifier(
            keyMaterial = EphemeralKeyWithoutCert(),
            clientIdScheme = ClientIdScheme.RedirectUri("https://verifier.example/callback"),
            presentationPolicy = integrityOnly,
        )
        val request = verifier.createAuthnRequest(
            OpenId4VpRequestOptions(
                presentationRequest = CredentialPresentationRequestBuilder(
                    RequestedCredential.SdJwt(AtomicAttribute2023, JsonClaimReference(AtomicAttribute2023.CLAIM_GIVEN_NAME))
                ).toDCQLRequest(),
            ),
            CreationOptions.Query("https://wallet.example/authorize"),
        ).getOrThrow()
        val wallet = KtorPresentationWallet(
            httpClient = HttpClient(MockEngine { error("The request is passed by value: there is nothing to fetch") }),
            holderAgent = holderAgent,
            wrpacAnchors = { emptySet() },
            wrprcAnchors = { emptySet() },
            userContinues = false,
        )

        wallet.present(request.url)

        wallet.rejections.shouldBeEmpty()
        verifier.validateAuthnResponse(wallet.opened.single()).getOrThrow()
            .shouldBeInstanceOf<AuthnResponseResult.Success>().validationReport.decision shouldBe
                ValidationDecision.ACCEPTED
    }
}
