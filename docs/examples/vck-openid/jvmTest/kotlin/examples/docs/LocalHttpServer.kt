package examples.docs

import at.asitplus.wallet.lib.HttpBody
import at.asitplus.wallet.lib.PreparedHttpRequest
import com.sun.net.httpserver.HttpServer
import io.ktor.http.*
import java.net.InetSocketAddress

/**
 * A server on a local port for the `send` examples: `/redirect` answers with a redirect to `/echo`, `/error` with
 * `400`, a `DPoP-Nonce` header and a JSON body, and `/echo` with what it has received, see [ECHO_OF_FORM_POST].
 */
class LocalHttpServer : AutoCloseable {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        createContext("/redirect") { exchange ->
            exchange.responseHeaders.add("Location", "/echo")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        createContext("/error") { exchange ->
            val body = ERROR_BODY.encodeToByteArray()
            exchange.responseHeaders.add("Content-Type", "application/json")
            exchange.responseHeaders.add("DPoP-Nonce", "fresh-nonce")
            exchange.sendResponseHeaders(400, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        createContext("/echo") { exchange ->
            val received = exchange.requestBody.readAllBytes().decodeToString()
            val body = listOf(
                exchange.requestMethod,
                exchange.requestHeaders.getFirst("Content-Type").orEmpty(),
                exchange.requestHeaders.getFirst("DPoP").orEmpty(),
                received,
            ).joinToString("|").encodeToByteArray()
            exchange.sendResponseHeaders(200, body.size.toLong())
            exchange.responseBody.use { it.write(body) }
        }
        start()
    }

    private val url = "http://127.0.0.1:${server.address.port}"

    val redirect = PreparedHttpRequest("$url/redirect", HttpMethod.Get)
    val error = PreparedHttpRequest("$url/error", HttpMethod.Get)
    val formPost = PreparedHttpRequest(
        url = "$url/echo",
        method = HttpMethod.Post,
        headers = headersOf("DPoP", "proof"),
        body = HttpBody(ContentType.Application.FormUrlEncoded, "grant_type=authorization_code"),
    )
    val postWithoutBody = PreparedHttpRequest("$url/echo", HttpMethod.Post)

    override fun close() = server.stop(0)

    companion object {
        const val ERROR_BODY = """{"error":"use_dpop_nonce"}"""
        const val ECHO_OF_FORM_POST = "POST|application/x-www-form-urlencoded|proof|grant_type=authorization_code"
    }
}
