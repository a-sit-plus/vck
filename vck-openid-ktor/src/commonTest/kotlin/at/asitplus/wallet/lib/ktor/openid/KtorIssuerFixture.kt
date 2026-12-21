package at.asitplus.wallet.lib.ktor.openid

import at.asitplus.catching
import at.asitplus.openid.CredentialFormatEnum
import at.asitplus.openid.OpenId4VciClaimsPathPointer
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.RequestParameters
import at.asitplus.openid.RequestParametersSerializer
import at.asitplus.openid.TokenRequestParameters
import at.asitplus.openid.decodeFromFormUrlEncoded
import at.asitplus.openid.toFormParameters
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.josef.ClientStatus
import at.asitplus.testballoon.matrix.matrixSuite
import at.asitplus.wallet.eupid.EU_PID_DOCTYPE
import at.asitplus.wallet.eupid.EuPidDataElements
import at.asitplus.wallet.eupidsdjwt.EU_PID_SD_JWT_METADATA_URL
import at.asitplus.wallet.eupidsdjwt.EU_PID_SD_JWT_VCT
import at.asitplus.wallet.eupidsdjwt.EuPidSdJwtDataElements
import at.asitplus.wallet.lib.agent.CredentialRenewalInfo
import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.FixedTimePeriodProvider
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.InMemoryIssuerCredentialStore
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.StatusListAgent
import at.asitplus.wallet.lib.data.AttributeIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.ISO_MDOC
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.SD_JWT
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.StatusListCwt
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.IdentifierListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationList
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.primitives.TokenStatus
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.ktor.openid.TestUtils.credentialDataProviderFun
import at.asitplus.wallet.lib.ktor.openid.TestUtils.dummyUser
import at.asitplus.wallet.lib.ktor.openid.TestUtils.respond
import at.asitplus.wallet.lib.ktor.openid.TestUtils.respondOAuth2Error
import at.asitplus.wallet.lib.ktor.openid.TestUtils.respondResourceServerError
import at.asitplus.wallet.lib.ktor.openid.TestUtils.verifyIsoMdocCredential
import at.asitplus.wallet.lib.ktor.openid.TestUtils.verifySdJwtCredential
import at.asitplus.wallet.lib.oauth2.AttestationBasedClientAuthenticationService
import at.asitplus.wallet.lib.oauth2.ClientAttestation
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.oauth2.SimpleAuthorizationService
import at.asitplus.wallet.lib.oauth2.TokenService
import at.asitplus.wallet.lib.oauth2.toHttpResponse
import at.asitplus.wallet.lib.oidvci.BuildClientAttestationJwt
import at.asitplus.wallet.lib.oidvci.CredentialAuthorizationServiceStrategy
import at.asitplus.wallet.lib.oidvci.JwtProofCreator
import at.asitplus.wallet.lib.oidvci.OpenId4VciClient
import at.asitplus.wallet.lib.oidvci.OpenId4VciServer
import at.asitplus.wallet.lib.oidvci.ProofValidator
import at.asitplus.wallet.lib.oidvci.toHttpResponse
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialChecks
import at.asitplus.wallet.lib.validation.CredentialValidationInput
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.RequiredClaimsPolicy
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.StatusValidator
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidationDecision
import at.asitplus.wallet.lib.validation.ValidationPolicy
import com.benasher44.uuid.uuid4
import io.github.aakira.napier.Napier
import io.kotest.engine.runBlocking
import io.kotest.matchers.collections.shouldBeSingleton
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.collections.shouldNotContain
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.client.request.*
import io.ktor.http.*
import io.ktor.util.*
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.json.buildJsonObject

/** A credential issuer behind a [MockEngine], and an [OpenId4VciKtorClient] talking to it. */
internal data class Context(
    val credentialKeyMaterial: KeyMaterial,
    val clientAuthKeyMaterial: KeyMaterial,
    val mockEngine: MockEngine,
    val openId4VciServer: OpenId4VciServer,
    val authorizationService: SimpleAuthorizationService,
    val statusListIssuer: StatusListAgent,
    val client: OpenId4VciKtorClient,
    /** Signs the client attestations the authorization service accepts. */
    val walletProvider: TestWalletProvider,
    /** The client ID of [client], also the one its client attestations are for. */
    val clientId: String,
    /** Signs the credentials and the signed issuer metadata, with a self-signed certificate. */
    val issuerKeyMaterial: KeyMaterial,
)

/** Sets up an issuer of [scheme] in [representation], issuing [attributes]. */
internal fun setup(
    scheme: CredentialScheme,
    representation: CredentialRepresentation,
    attributes: Map<String, String>,
    revocationKind: RevocationList.Kind = RevocationList.Kind.STATUS_LIST,
): Context {
    val walletProvider = runBlocking { TestWalletProvider() }
    val credentialKeyMaterial = EphemeralKeyWithoutCert()
    val clientAuthKeyMaterial = EphemeralKeyWithoutCert()
    val credentialSchemes = setOf(scheme)
    val authorizationEndpointPath = "/authorize"
    val tokenEndpointPath = "/token"
    val credentialEndpointPath = "/credential"
    val nonceEndpointPath = "/nonce"
    val parEndpointPath = "/par"
    val challengeEndpointPath = "/challenge"
    val publicContext = "https://issuer.example.com"
    val authorizationService = SimpleAuthorizationService(
        strategy = CredentialAuthorizationServiceStrategy(credentialSchemes),
        publicContext = publicContext,
        authorizationEndpointPath = authorizationEndpointPath,
        tokenEndpointPath = tokenEndpointPath,
        pushedAuthorizationRequestEndpointPath = parEndpointPath,
        challengeEndpointPath = challengeEndpointPath,
        clientAuthenticationService = AttestationBasedClientAuthenticationService(
            clientAttestationValidator = walletProvider.clientAttestationValidator,
        ),
        tokenService = TokenService.jwt(
            issueRefreshTokens = true
        ),
    )
    val issuerCredentialStore = InMemoryIssuerCredentialStore()
    val issuer = IssuerAgent(
        keyMaterial = EphemeralKeyWithSelfSignedCert(),
        issuerCredentialStore = issuerCredentialStore,
        identifier = "https://issuer.example.com/".toUri(),
        randomSource = RandomSource.Default
    )
    val statusListIssuer = StatusListAgent(issuerCredentialStore = issuerCredentialStore)
    val openId4VciServer = OpenId4VciServer(
        authorizationService = authorizationService,
        issuer = issuer,
        credentialSchemes = credentialSchemes,
        publicContext = publicContext,
        credentialEndpointPath = credentialEndpointPath,
        nonceEndpointPath = nonceEndpointPath,
        proofValidator = ProofValidator(
            publicContext = publicContext
        )
    )
    val mockEngine = MockEngine { request ->
        when {
            request.url.rawSegments.drop(1) == OpenIdConstants.WellKnownPaths.CredentialIssuer ->
                respond(openId4VciServer.metadataHttpResponse(request.headers[HttpHeaders.Accept]).getOrThrow())

            request.url.rawSegments.drop(1) == OpenIdConstants.WellKnownPaths.OauthAuthorizationServer ->
                respond(authorizationService.metadata().toHttpResponse())

            request.url.fullPath.startsWith(parEndpointPath) -> {
                val requestBody = request.body.toByteArray().decodeToString()
                val authnRequest: RequestParameters =
                    RequestParametersSerializer.decodeFormParameters(requestBody.toFormParameters())
                authorizationService.parWithDpopNonce(authnRequest, request.toRequestInfo()).fold(
                    onSuccess = { respond(it.toHttpResponse()) },
                    onFailure = { respondOAuth2Error(it) }
                )
            }

            request.url.fullPath.startsWith(authorizationEndpointPath) -> {
                val requestBody = request.body.toByteArray().decodeToString()
                val queryParameters: Map<String, String> =
                    request.url.parameters.toMap().entries.associate { it.key to it.value.first() }
                val authnRequest: RequestParameters =
                    if (requestBody.isEmpty()) RequestParametersSerializer.decodeFormParameters(queryParameters)
                    else RequestParametersSerializer.decodeFormParameters(requestBody.toFormParameters())
                authorizationService.authorize(authnRequest) { catching { dummyUser() } }.fold(
                    onSuccess = { respond(it.toHttpResponse()) },
                    onFailure = { respondOAuth2Error(it) }
                )
            }

            request.url.fullPath.startsWith(tokenEndpointPath) -> {
                val requestBody = request.body.toByteArray().decodeToString()
                val params: TokenRequestParameters = requestBody.decodeFromFormUrlEncoded<TokenRequestParameters>()
                authorizationService.tokenWithDpopNonce(params, request.toRequestInfo()).fold(
                    onSuccess = { respond(it.toHttpResponse()) },
                    onFailure = { respondOAuth2Error(it) }
                )
            }

            request.url.fullPath.startsWith(nonceEndpointPath) -> {
                respond(openId4VciServer.nonceWithDpopNonce().getOrThrow().toHttpResponse())
            }

            request.url.fullPath.startsWith(challengeEndpointPath) -> {
                authorizationService.attestationChallenge().getOrThrow().shouldNotBeNull()
                    .let { respond(it.toHttpResponse()) }
            }

            request.url.fullPath.startsWith(credentialEndpointPath) -> {
                val requestBody = request.body.toByteArray().decodeToString()
                val authn = request.headers[HttpHeaders.Authorization].shouldNotBeNull()
                openId4VciServer.credential(
                    authorizationHeader = authn,
                    params = OpenId4VciClient.CredentialRequest.parse(requestBody).getOrThrow(),
                    credentialDataProvider = credentialDataProviderFun(
                        scheme = scheme,
                        representation = representation,
                        attributes = attributes,
                        revocationKind = revocationKind,
                    ),
                    request = request.toRequestInfo(),
                ).fold(
                    onSuccess = { respond(it.toHttpResponse()) },
                    onFailure = { respondResourceServerError(it, authn) }
                )
            }

            else -> respondError(HttpStatusCode.NotFound)
                .also { Napier.w("NOT MATCHED ${request.url.fullPath}") }
        }
    }
    val clientId = "https://example.com/rp"

    return Context(
        credentialKeyMaterial = credentialKeyMaterial,
        clientAuthKeyMaterial = clientAuthKeyMaterial,
        mockEngine = mockEngine,
        openId4VciServer = openId4VciServer,
        authorizationService = authorizationService,
        statusListIssuer = statusListIssuer,
        client = OpenId4VciKtorClient(
            httpClient = HttpClient(mockEngine),
            oauth2Client = OAuth2Client(clientId = clientId),
            vciClient = OpenId4VciClient(proofCreators = listOf(JwtProofCreator(credentialKeyMaterial, clientId))),
            clientAttestation = ClientAttestation(clientAuthKeyMaterial) {
                catching {
                    BuildClientAttestationJwt(
                        walletProvider.signJwt,
                        clientId = clientId,
                        clientKey = clientAuthKeyMaterial.jsonWebKey,
                        clientStatus = ClientStatus(buildJsonObject {  }, Clock.System.now().plus(5.minutes)),
                    )
                }
            },
        ),
        walletProvider = walletProvider,
        clientId = clientId,
        issuerKeyMaterial = issuer.keyMaterial,
    )
}
