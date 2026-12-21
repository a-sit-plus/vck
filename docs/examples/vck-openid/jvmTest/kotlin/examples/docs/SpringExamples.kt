package examples.docs

import at.asitplus.wallet.lib.HttpBody
import at.asitplus.wallet.lib.PreparedHttpRequest
import at.asitplus.wallet.lib.PreparedHttpResponse
import at.asitplus.wallet.lib.ReceivedHttpResponse
import at.asitplus.wallet.lib.oauth2.AuthorizationServerFixture
import at.asitplus.wallet.lib.oauth2.RequestInfo
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldStartWith
import io.ktor.http.ContentType
import io.ktor.http.Headers
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.client.RestClient
import java.net.URI
import java.net.http.HttpClient

/** Sends the requests of VC-K's protocol clients with Spring's `RestClient`. */
class RestClientSender {
    // --8<-- [start:spring-client-send]
/* (1)! */val httpClient = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
    val restClient = RestClient.builder().requestFactory(JdkClientHttpRequestFactory(httpClient)).build()

    fun send(request: PreparedHttpRequest): ReceivedHttpResponse = restClient
        .method(HttpMethod.valueOf(request.method.value))
        .uri(URI.create(request.url))
        .headers { headers -> request.headers.forEach { name, values -> headers.addAll(name, values) } }
        .apply {
            request.body?.let {
                contentType(MediaType.parseMediaType(it.contentType.toString())).body(it.text.encodeToByteArray())
            }
        }
    /* (2)! */.exchange { _, response ->
            ReceivedHttpResponse(
                status = HttpStatusCode.fromValue(response.statusCode.value()),
                headers = Headers.build { response.headers.forEach { name, values -> appendAll(name, values) } },
                body = response.body.readAllBytes().decodeToString(),
            )
        }
    // --8<-- [end:spring-client-send]
}

// --8<-- [start:spring-server-response]
fun PreparedHttpResponse.toResponseEntity(): ResponseEntity<ByteArray> {
    val response = ResponseEntity.status(status.value)
    headers.forEach { name, values -> response.header(name, *values.toTypedArray()) }
    body?.let { response.contentType(MediaType.parseMediaType(it.contentType.toString())) }
    return response.body(body?.text?.encodeToByteArray())
}
// --8<-- [end:spring-server-response]

// --8<-- [start:spring-issuer-controller]
@RestController
class CredentialIssuerController(private val issuer: CredentialIssuerEndpoints) {

    @GetMapping("/.well-known/openid-credential-issuer")
    suspend fun getMetadata(@RequestHeader(HttpHeaders.ACCEPT, required = false) accept: String?) =
        issuer.issuerMetadata(accept).toResponseEntity()

    @PostMapping("/nonce")
    suspend fun postNonce() = issuer.nonce().toResponseEntity()

    @PostMapping("/credential")
    suspend fun postCredential(
        @RequestHeader(HttpHeaders.AUTHORIZATION, defaultValue = "") authorization: String,
        @RequestHeader headers: HttpHeaders,
        @RequestBody body: String,
    ) = issuer.credential(
        authorizationHeader = authorization,
        requestBody = body,
        requestInfo = RequestInfo(
        /* (1)! */url = "https://issuer.example/credential",
            method = io.ktor.http.HttpMethod.Post,
            headers = Headers.build { headers.forEach { name, values -> appendAll(name, values) } },
        ),
    ).toResponseEntity()
}
// --8<-- [end:spring-issuer-controller]

val SpringExamples by testSuite {

    test("a redirect is returned, not followed") {
        LocalHttpServer().use { server ->
            val sender = RestClientSender()

            val response = sender.send(server.redirect)

            response.apply {
                status shouldBe HttpStatusCode.Found
                headers["Location"] shouldBe "/echo"
            }
        }
    }

    test("an error status is returned with its headers and body") {
        LocalHttpServer().use { server ->
            val sender = RestClientSender()

            val response = sender.send(server.error)

            response.apply {
                status shouldBe HttpStatusCode.BadRequest
                headers["DPoP-Nonce"] shouldBe "fresh-nonce"
                body shouldBe LocalHttpServer.ERROR_BODY
            }
        }
    }

    test("headers and body are sent with the content type of the body, unchanged") {
        LocalHttpServer().use { server ->
            val sender = RestClientSender()

            val response = sender.send(server.formPost)

            response.body shouldBe LocalHttpServer.ECHO_OF_FORM_POST
        }
    }

    test("a POST without a body is sent") {
        LocalHttpServer().use { server ->
            val sender = RestClientSender()

            val response = sender.send(server.postWithoutBody)

            response.apply {
                status shouldBe HttpStatusCode.OK
                body shouldStartWith "POST|"
            }
        }
    }

    test("a prepared response is written out with status, headers, content type and body") {
        val prepared = PreparedHttpResponse(
            status = HttpStatusCode.Unauthorized,
            headers = headersOf("WWW-Authenticate", "DPoP"),
            body = HttpBody(ContentType.Application.Json, """{"error":"invalid_token"}"""),
        )

        val response = prepared.toResponseEntity()

        response.apply {
            statusCode.value() shouldBe 401
            headers.getFirst("WWW-Authenticate") shouldBe "DPoP"
            headers.contentType shouldBe MediaType.APPLICATION_JSON
            body.shouldNotBeNull().decodeToString() shouldBe """{"error":"invalid_token"}"""
        }
    }

    test("the controller serves a nonce") {
        val controller = CredentialIssuerController(AuthorizationServerFixture(requirePAR = false).credentialIssuerEndpoints())

        val response = controller.postNonce()

        response.apply {
            statusCode.value() shouldBe 200
            headers.cacheControl shouldBe "no-store"
            body.shouldNotBeNull().decodeToString() shouldContain "c_nonce"
        }
    }

    test("the controller answers a credential request without an access token with 401") {
        val controller = CredentialIssuerController(AuthorizationServerFixture(requirePAR = false).credentialIssuerEndpoints())

        val response = controller.postCredential("", HttpHeaders(), MINIMAL_CREDENTIAL_REQUEST)

        response.apply {
            statusCode.value() shouldBe 401
            headers.getFirst(HttpHeaders.WWW_AUTHENTICATE).shouldNotBeNull()
        }
    }
}
