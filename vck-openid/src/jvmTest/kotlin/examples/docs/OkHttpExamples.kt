package examples.docs

import at.asitplus.wallet.lib.PreparedHttpRequest
import at.asitplus.wallet.lib.ReceivedHttpResponse
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldStartWith
import io.ktor.http.Headers
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/** Sends the requests of VC-K's protocol clients with OkHttp. */
class OkHttpSender {
    // --8<-- [start:okhttp-client-send]
    val client = OkHttpClient.Builder()
    /* (1)! */.followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .build()

    fun send(request: PreparedHttpRequest): ReceivedHttpResponse {
        val contentType = request.body?.contentType?.toString()?.toMediaType()
    /* (2)! */val body = request.body?.text?.encodeToByteArray()?.toRequestBody(contentType)
    /* (3)! */val emptyBody = ByteArray(0).toRequestBody().takeIf { request.method == HttpMethod.Post }
        val okHttpRequest = Request.Builder()
            .url(request.url)
            .apply { request.headers.forEach { name, values -> values.forEach { addHeader(name, it) } } }
            .method(request.method.value, body ?: emptyBody)
            .build()

    /* (4)! */return client.newCall(okHttpRequest).execute().use { response ->
            ReceivedHttpResponse(
                status = HttpStatusCode.fromValue(response.code),
                headers = Headers.build { response.headers.forEach { (name, value) -> append(name, value) } },
                body = response.body.string(),
            )
        }
    }
    // --8<-- [end:okhttp-client-send]
}

val OkHttpExamples by testSuite {

    test("a redirect is returned, not followed") {
        LocalHttpServer().use { server ->
            val sender = OkHttpSender()

            val response = sender.send(server.redirect)

            response.apply {
                status shouldBe HttpStatusCode.Found
                headers["Location"] shouldBe "/echo"
            }
        }
    }

    test("an error status is returned with its headers and body") {
        LocalHttpServer().use { server ->
            val sender = OkHttpSender()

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
            val sender = OkHttpSender()

            val response = sender.send(server.formPost)

            response.body shouldBe LocalHttpServer.ECHO_OF_FORM_POST
        }
    }

    test("a POST without a body is sent") {
        LocalHttpServer().use { server ->
            val sender = OkHttpSender()

            val response = sender.send(server.postWithoutBody)

            response.apply {
                status shouldBe HttpStatusCode.OK
                body shouldStartWith "POST|"
            }
        }
    }
}
