package examples.docs

import at.asitplus.wallet.lib.HttpBody
import at.asitplus.wallet.lib.PreparedHttpResponse
import at.asitplus.wallet.lib.oauth2.AuthorizationServerFixture
import at.asitplus.wallet.lib.oauth2.RequestInfo
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.testing.*

// --8<-- [start:ktor-server-response]
suspend fun ApplicationCall.respondPrepared(prepared: PreparedHttpResponse) {
    prepared.headers.forEach { name, values -> values.forEach { response.headers.append(name, it) } }
    prepared.body?.let { respondText(it.text, it.contentType, prepared.status) } ?: respond(prepared.status)
}
// --8<-- [end:ktor-server-response]

// --8<-- [start:ktor-issuer-routes]
fun Application.credentialIssuer(issuer: CredentialIssuerEndpoints) = routing {
    get("/.well-known/openid-credential-issuer") {
        call.respondPrepared(issuer.issuerMetadata(call.request.headers[HttpHeaders.Accept]))
    }
    post("/nonce") { call.respondPrepared(issuer.nonce()) }
    post("/credential") {
        call.respondPrepared(
            issuer.credential(
                authorizationHeader = call.request.headers[HttpHeaders.Authorization].orEmpty(),
                requestBody = call.receiveText(),
                requestInfo = RequestInfo(
            /* (1)! */url = "https://issuer.example/credential",
                    method = call.request.httpMethod,
                    headers = call.request.headers,
                ),
            )
        )
    }
}
// --8<-- [end:ktor-issuer-routes]

val KtorServerExamples by testSuite {

    test("a prepared response is written out with status, headers, content type and body") {
        val prepared = PreparedHttpResponse(
            status = HttpStatusCode.Unauthorized,
            headers = headersOf("WWW-Authenticate", "DPoP"),
            body = HttpBody(ContentType.Application.Json, """{"error":"invalid_token"}"""),
        )

        testApplication {
            application { routing { get("/") { call.respondPrepared(prepared) } } }

            val response = client.get("/")

            response.apply {
                status shouldBe HttpStatusCode.Unauthorized
                headers["WWW-Authenticate"] shouldBe "DPoP"
                contentType()?.withoutParameters() shouldBe ContentType.Application.Json
                bodyAsText() shouldBe """{"error":"invalid_token"}"""
            }
        }
    }

    test("the routes serve a nonce") {
        val endpoints = AuthorizationServerFixture(requirePAR = false).credentialIssuerEndpoints()

        testApplication {
            application { credentialIssuer(endpoints) }

            val response = client.post("/nonce")

            response.apply {
                status shouldBe HttpStatusCode.OK
                headers[HttpHeaders.CacheControl] shouldBe "no-store"
                bodyAsText() shouldContain "c_nonce"
            }
        }
    }

    test("the routes answer a credential request without an access token with 401") {
        val endpoints = AuthorizationServerFixture(requirePAR = false).credentialIssuerEndpoints()

        testApplication {
            application { credentialIssuer(endpoints) }

            val response = client.post("/credential") { setBody(MINIMAL_CREDENTIAL_REQUEST) }

            response.apply {
                status shouldBe HttpStatusCode.Unauthorized
                headers[HttpHeaders.WWWAuthenticate].shouldNotBeNull()
            }
        }
    }
}
