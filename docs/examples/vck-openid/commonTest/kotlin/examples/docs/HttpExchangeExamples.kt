package examples.docs

import at.asitplus.wallet.lib.HttpExchange
import at.asitplus.wallet.lib.HttpStep
import at.asitplus.wallet.lib.PreparedHttpRequest
import at.asitplus.wallet.lib.PreparedHttpResponse
import at.asitplus.wallet.lib.ReceivedHttpResponse
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.data.ConstantIndex.AtomicAttribute2023
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.oauth2.AuthorizationServerFixture
import at.asitplus.wallet.lib.oidvci.OAuth2AuthorizationServerAdapter
import at.asitplus.wallet.lib.oauth2.RequestInfo
import at.asitplus.wallet.lib.oauth2.bodyText
import at.asitplus.wallet.lib.oauth2.toResourceServerHttpResponse
import at.asitplus.wallet.lib.oidvci.CredentialDataProviderFun
import at.asitplus.wallet.lib.oidvci.OAuth2Exception
import at.asitplus.wallet.lib.oidvci.OpenId4VciClient
import at.asitplus.wallet.lib.oidvci.OpenId4VciProtocolClient
import at.asitplus.wallet.lib.oidvci.OpenId4VciServer
import at.asitplus.wallet.lib.oidvci.toHttpResponse
import at.asitplus.wallet.lib.openid.DummyOAuth2IssuerCredentialDataProvider
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.ktor.http.*

/**
 * Runs [HttpExchange]s with [send], which stands for the HTTP client of the application. The manual shows [send] for
 * several clients, see the examples in `src/jvmTest/kotlin/examples/docs`.
 */
class ExchangeRunner(private val send: suspend (PreparedHttpRequest) -> ReceivedHttpResponse) {
    // --8<-- [start:http-exchange-execute]
    suspend fun <T> execute(exchange: HttpExchange<T>): T {
        var step = exchange.next().getOrThrow()
    /* (1)! */while (step is HttpStep.Send) step = exchange.next(send(step.request.http)).getOrThrow()
        return (step as HttpStep.Done).value
    }
    // --8<-- [end:http-exchange-execute]
}

/**
 * The endpoints of a credential issuer, independent of the HTTP framework that serves them. The manual maps them to
 * Spring, http4k and Ktor, see the examples in `src/jvmTest/kotlin/examples/docs`.
 */
class CredentialIssuerEndpoints(
    authorizationServer: OAuth2AuthorizationServerAdapter,
    issuerAgent: Issuer,
    private val credentialDataProvider: CredentialDataProviderFun,
) {
    // --8<-- [start:oid4vci-issuer-server]
    val credentialIssuer = OpenId4VciServer(
        publicContext = "https://issuer.example",
        credentialSchemes = setOf(AtomicAttribute2023),
    /* (1)! */authorizationService = authorizationServer,
        issuer = issuerAgent,
        credentialEndpointPath = "/credential",
        nonceEndpointPath = "/nonce",
    )

/* (2)! */suspend fun issuerMetadata(acceptHeader: String?): PreparedHttpResponse =
        credentialIssuer.metadataHttpResponse(acceptHeader).getOrThrow()

/* (3)! */suspend fun nonce(): PreparedHttpResponse = credentialIssuer.nonceWithDpopNonce().getOrThrow().toHttpResponse()

/* (4)! */suspend fun credential(
        authorizationHeader: String,
        requestBody: String,
        requestInfo: RequestInfo,
    ): PreparedHttpResponse = credentialIssuer.credential(
        authorizationHeader = authorizationHeader,
        params = OpenId4VciClient.CredentialRequest.parse(requestBody).getOrThrow(),
        request = requestInfo,
        credentialDataProvider = credentialDataProvider,
    ).fold(
        onSuccess = { it.toHttpResponse() },
    /* (5)! */onFailure = { (it as? OAuth2Exception)?.toResourceServerHttpResponse(authorizationHeader) ?: throw it },
    )
    // --8<-- [end:oid4vci-issuer-server]
}

/** The endpoints of the manual, on the authorization server of an [AuthorizationServerFixture]. */
fun AuthorizationServerFixture.credentialIssuerEndpoints() = CredentialIssuerEndpoints(
    authorizationServer = authorizationService,
    issuerAgent = IssuerAgent(identifier = "https://issuer.example".toUri(), randomSource = RandomSource.Default),
    credentialDataProvider = DummyOAuth2IssuerCredentialDataProvider,
)

/** A credential request that is well-formed, for requests that fail before it is looked at. */
const val MINIMAL_CREDENTIAL_REQUEST = """{"credential_configuration_id":"none"}"""

val HttpExchangeExamples by testSuite {

    test("execute sends every request of an exchange and returns its value") {
        val fixture = AuthorizationServerFixture(requirePAR = false)
        val runner = ExchangeRunner(fixture.http.handle)
        val credentialIssuer = fixture.openId4VciServer.metadata.credentialIssuer

        val metadata = runner.execute(OpenId4VciProtocolClient().loadIssuerMetadata(credentialIssuer))

        metadata.credentialIssuer shouldBe credentialIssuer
    }

    test("the issuer serves its metadata") {
        val endpoints = AuthorizationServerFixture(requirePAR = false).credentialIssuerEndpoints()

        val response = endpoints.issuerMetadata(acceptHeader = null)

        response.apply {
            status shouldBe HttpStatusCode.OK
            bodyText shouldContain "https://issuer.example/credential"
        }
    }

    test("the issuer serves a nonce that must not be cached") {
        val endpoints = AuthorizationServerFixture(requirePAR = false).credentialIssuerEndpoints()

        val response = endpoints.nonce()

        response.apply {
            status shouldBe HttpStatusCode.OK
            headers[HttpHeaders.CacheControl] shouldBe "no-store"
            bodyText shouldContain "c_nonce"
        }
    }

    test("the issuer answers a credential request without an access token with 401") {
        val endpoints = AuthorizationServerFixture(requirePAR = false).credentialIssuerEndpoints()

        val response = endpoints.credential(
            authorizationHeader = "",
            requestBody = MINIMAL_CREDENTIAL_REQUEST,
            requestInfo = RequestInfo("https://issuer.example/credential", HttpMethod.Post),
        )

        response.apply {
            status shouldBe HttpStatusCode.Unauthorized
            headers[HttpHeaders.WWWAuthenticate].shouldNotBeNull()
        }
    }
}
