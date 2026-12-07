package at.asitplus.wallet.lib.jws

import at.asitplus.openid.HttpMethodSerializer
import at.asitplus.openid.UrlSerializer
import at.asitplus.signum.indispensable.io.InstantLongSerializer
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC7519
import at.asitplus.signum.indispensable.josef.JwtClaimNames.IanaRegistered.ClaimNames.RFC9449
import at.asitplus.signum.indispensable.josef.JwtPayload
import io.ktor.http.*
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlin.time.Instant

/**
 * Claims of a DPoP proof, see [RFC 9449, Section 4.2](https://datatracker.ietf.org/doc/html/rfc9449#section-4.2).
 */
@Serializable
data class JwtPayloadDpop(
    @SerialName(RFC7519.JTI)
    override val jwtId: String,

    /** The HTTP method of the request. */
    @SerialName(RFC9449.HTM)
    @Serializable(with = HttpMethodSerializer::class)
    val httpMethod: HttpMethod,

    /** The HTTP target URI of the request, without query and fragment, see [httpTargetUri]. */
    @SerialName(RFC9449.HTU)
    @Serializable(with = UrlSerializer::class)
    val httpTargetUrl: Url,

    /** Hash of the access token, when presenting one. */
    @SerialName(RFC9449.ATH)
    val accessTokenHash: String? = null,

    @SerialName(RFC7519.IAT)
    @Serializable(with = InstantLongSerializer::class)
    override val issuedAt: Instant,

    /** The nonce the server provided. */
    @SerialName(RFC9449.NONCE)
    val nonce: String? = null,
) : JwtPayload {
    override val issuer: String? get() = null
    override val subject: String? get() = null
    override val audience: List<String>? get() = null
    override val notBefore: Instant? get() = null
    override val expiration: Instant? get() = null

    companion object {
        /**
         * The HTTP target URI of a request to [url], as in `htu`: without query and fragment (RFC 9449, 4.2), which
         * are ignored when checking it (4.3).
         */
        fun httpTargetUri(url: Url): Url = URLBuilder(url).apply {
            parameters.clear()
            trailingQuery = false
            fragment = ""
        }.build()
    }
}
