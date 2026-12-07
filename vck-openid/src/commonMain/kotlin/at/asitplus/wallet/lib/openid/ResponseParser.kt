package at.asitplus.wallet.lib.openid

import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.dcapi.OpenId4VpResponse
import at.asitplus.openid.AuthenticationResponseParameters
import at.asitplus.openid.ResponseParametersFrom
import at.asitplus.signum.indispensable.josef.JweDecrypted
import at.asitplus.signum.indispensable.josef.JweEncrypted
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.wallet.lib.DeferredKeyDecryptJwe
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.jws.DecryptJwe
import at.asitplus.wallet.lib.jws.DecryptJweFun
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.VerifyJwsObject
import at.asitplus.wallet.lib.jws.VerifyJwsObjectFun
import at.asitplus.openid.decodeFromFormUrlEncoded
import at.asitplus.openid.decodeFromFragmentOrQuery
import io.ktor.http.*
import kotlin.coroutines.cancellation.CancellationException
import kotlin.jvm.JvmOverloads

/**
 * Parses authentication responses for [OpenId4VpVerifier]
 */
class ResponseParser @JvmOverloads constructor(
    private val decryptJwe: DecryptJweFun = DeferredKeyDecryptJwe { EphemeralKeyWithoutCert() },
    private val verifyJwsObject: VerifyJwsObjectFun = VerifyJwsObject(),
) {
    /**
     * Parses [AuthenticationResponseParameters], where [input] is either:
     * - a URL, containing parameters in the fragment, e.g. `https://example.com#id_token=...`
     * - a URL, containing parameters in the query, e.g. `https://example.com?id_token=...`
     * - parameters encoded as a POST body, e.g. `id_token=...&vp_token=...`
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun parseAuthnResponse(input: String): ResponseParametersFrom =
        input.parseResponseParameters().extractFromJar()

    /**
     * Parses [AuthenticationResponseParameters], where [input] is a signed or unsigned DC API
     * response.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun parseAuthnResponse(input: OpenId4VpResponse) =
        ResponseParametersFrom.DcApi.createFromOpenId4VpResponse(input).extractFromJar()

    private fun String.parseResponseParameters(): ResponseParametersFrom = parseUrlSafe(this)
        ?: parsePostBodySafe(this)
        ?: throw IllegalArgumentException("Can't parse input: $this")

    private fun parsePostBodySafe(input: String) =
        catchingUnwrapped { input.parseAsPostBody() }.getOrNull()

    /** Treat input as POST body, parse parameters */
    private fun String.parseAsPostBody() = if (contains("=")) {
        decodeFromFormUrlEncoded<AuthenticationResponseParameters>()
            .let { ResponseParametersFrom.Post(it) }
    } else null

    private fun parseUrlSafe(input: String) =
        catchingUnwrapped { input.parseAsUrl() }.getOrNull()

    /**
     * Treat input as URL, parse fragment or query. Returns `null` if the input carries neither, which is how a POST
     * body gets here: [Url] happily parses it as a path, and only the absence of parameters tells us it is not a URL.
     */
    private fun String.parseAsUrl() = with(Url(this)) {
        decodeFromFragmentOrQuery<AuthenticationResponseParameters>()?.let { ResponseParametersFrom.Uri(this, it) }
    }

    /**
     * Extracts [AuthenticationResponseParameters] from [this@extractFromJar] if it is encoded there as
     * [AuthenticationResponseParameters.response], which may be a JWS or JWE.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    internal suspend fun ResponseParametersFrom.extractFromJar() = parameters.response?.let { encodedResponse ->
        catching { JwsCompact<JwsHeaderRfc7515, AuthenticationResponseParameters>(encodedResponse) }.getOrNull()
            ?.let { jws ->
                verifyJwsObject(jws).getOrElse {
                    throw IllegalArgumentException("JWS not verified: $encodedResponse", it)
                }
                ResponseParametersFrom.JwsSigned(jws, this, jws.payload, this.clientIdRequired)
            } ?: encodedResponse.fromJwe()?.let { jwe ->
            ResponseParametersFrom.JweDecrypted(jwe, this, jwe.payload, this.clientIdRequired)
        } ?: throw IllegalArgumentException("Got encoded response, but could not deserialize it from $this")
    } ?: this

    private suspend fun String.fromJwe(): JweDecrypted<AuthenticationResponseParameters>? =
        catchingUnwrapped { JweEncrypted.deserialize(this) }.getOrNull()?.let { encrypted ->
            decryptJwe(encrypted).getOrThrow().let { decrypted ->
                JweDecrypted(decrypted.header, decrypted.parseResponseParams())
            }
        }

    private fun JweDecrypted<String>.parseResponseParams(): AuthenticationResponseParameters =
        joseCompliantSerializer.decodeFromString<AuthenticationResponseParameters>(payload)
}
