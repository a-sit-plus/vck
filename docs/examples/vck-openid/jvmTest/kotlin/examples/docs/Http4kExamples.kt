package examples.docs

import at.asitplus.wallet.lib.HttpBody
import at.asitplus.wallet.lib.PreparedHttpResponse
import at.asitplus.wallet.lib.oauth2.AuthorizationServerFixture
import at.asitplus.wallet.lib.oauth2.RequestInfo
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.ktor.http.ContentType
import io.ktor.http.Headers
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.util.flattenEntries
import kotlinx.coroutines.runBlocking
import org.http4k.core.HttpHandler
import org.http4k.core.Method
import org.http4k.core.Request
import org.http4k.core.Response
import org.http4k.core.Status
import org.http4k.routing.bind
import org.http4k.routing.routes

// --8<-- [start:http4k-server-response]
fun PreparedHttpResponse.toHttp4k(): Response {
    var response = Response(Status(status.value, status.description)).headers(headers.flattenEntries())
    body?.let { response = response.header("Content-Type", it.contentType.toString()).body(it.text) }
    return response
}
// --8<-- [end:http4k-server-response]

// --8<-- [start:http4k-issuer-routes]
fun issuerRoutes(issuer: CredentialIssuerEndpoints): HttpHandler = routes(
    "/.well-known/openid-credential-issuer" bind Method.GET to { request ->
    /* (1)! */runBlocking { issuer.issuerMetadata(request.header("Accept")).toHttp4k() }
    },
    "/nonce" bind Method.POST to { runBlocking { issuer.nonce().toHttp4k() } },
    "/credential" bind Method.POST to { request ->
        runBlocking {
            issuer.credential(
                authorizationHeader = request.header("Authorization").orEmpty(),
                requestBody = request.bodyString(),
                requestInfo = RequestInfo(
            /* (2)! */url = "https://issuer.example/credential",
                    method = HttpMethod.Post,
                    headers = Headers.build { request.headers.forEach { (name, value) -> value?.let { append(name, it) } } },
                ),
            ).toHttp4k()
        }
    },
)
// --8<-- [end:http4k-issuer-routes]

val Http4kExamples by testSuite {

    test("a prepared response is written out with status, headers, content type and body") {
        val prepared = PreparedHttpResponse(
            status = HttpStatusCode.Unauthorized,
            headers = headersOf("WWW-Authenticate", "DPoP"),
            body = HttpBody(ContentType.Application.Json, """{"error":"invalid_token"}"""),
        )

        val response = prepared.toHttp4k()

        response.apply {
            status.code shouldBe 401
            header("WWW-Authenticate") shouldBe "DPoP"
            header("Content-Type") shouldBe "application/json"
            bodyString() shouldBe """{"error":"invalid_token"}"""
        }
    }

    test("the routes serve a nonce") {
        val routes = issuerRoutes(AuthorizationServerFixture(requirePAR = false).credentialIssuerEndpoints())

        val response = routes(Request(Method.POST, "/nonce"))

        response.apply {
            status.code shouldBe 200
            header("Cache-Control") shouldBe "no-store"
            bodyString() shouldContain "c_nonce"
        }
    }

    test("the routes answer a credential request without an access token with 401") {
        val routes = issuerRoutes(AuthorizationServerFixture(requirePAR = false).credentialIssuerEndpoints())

        val response = routes(Request(Method.POST, "/credential").body(MINIMAL_CREDENTIAL_REQUEST))

        response.apply {
            status.code shouldBe 401
            header("WWW-Authenticate").shouldNotBeNull()
        }
    }
}
