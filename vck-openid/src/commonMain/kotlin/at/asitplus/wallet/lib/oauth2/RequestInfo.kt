package at.asitplus.wallet.lib.oauth2

import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwtPayloadClientAttestation
import at.asitplus.wallet.lib.jws.JwtPayloadClientAttestationPop
import at.asitplus.wallet.lib.jws.JwtPayloadDpop
import io.ktor.http.*
import kotlin.jvm.JvmOverloads

/** Holds information about the HTTP request the client has made, to validate client authentication. */
data class RequestInfo @JvmOverloads constructor(
    /** URL that has been used to send this request. */
    val url: String,
    /** HTTP method that the client has used. */
    val method: HttpMethod,
    /** Headers as received from the client. */
    val headers: Headers? = null,
) {

    // To be made internal after 8.0.0
    internal constructor(
        url: String,
        method: HttpMethod,
        dpop: JwsCompact<JwsHeaderRfc7515, JwtPayloadDpop>? = null,
        clientAttestation: JwsCompact<JwsHeaderRfc7515, JwtPayloadClientAttestation>? = null,
        clientAttestationPop: JwsCompact<JwsHeaderRfc7515, JwtPayloadClientAttestationPop>? = null,
    ) : this(
        url = url,
        method = method,
        headers = headers {
            dpop?.let { set(HttpHeaders.DPoP, dpop.toString()) }
            clientAttestation?.let { set(HttpHeaders.OAuthClientAttestation, clientAttestation.toString()) }
            clientAttestationPop?.let { set(HttpHeaders.OAuthClientAttestationPop, clientAttestationPop.toString()) }
        }
    )

    /** Value of the header `DPoP` (RFC 9449). The value of the header is a JSON Web Token (JWT) */
    val dpop: JwsCompact<JwsHeaderRfc7515, JwtPayloadDpop>?
        get() = headers.parseSingletonJwt(HttpHeaders.DPoP)

    /**
     * Value of the header `OAuth-Client-Attestation` (OAuth 2.0 Attestation-Based Client Authentication).
     * A JWT that conforms to the structure and syntax as defined in Section 4.2
     */
    val clientAttestation: JwsCompact<JwsHeaderRfc7515, JwtPayloadClientAttestation>?
        get() = headers.parseSingletonJwt(HttpHeaders.OAuthClientAttestation)

    /**
     * Value of the header `OAuth-Client-Attestation-PoP` (OAuth 2.0 Attestation-Based Client Authentication).
     * A JWT that adheres to the structure and syntax as defined in Section 4.3
     */
    val clientAttestationPop: JwsCompact<JwsHeaderRfc7515, JwtPayloadClientAttestationPop>?
        get() = headers.parseSingletonJwt(HttpHeaders.OAuthClientAttestationPop)

    /** Reads and parses the value of `headerName`, and also checks that there is exactly one such header. */
    private inline fun <reified P> Headers?.parseSingletonJwt(headerName: String): JwsCompact<JwsHeaderRfc7515, P>? =
        this?.contains(headerName)?.takeIf { it }?.let {
            catchingUnwrapped {
                getAll(headerName).orEmpty().single().let { JwsCompact<JwsHeaderRfc7515, P>(it) }
            }.getOrNull()
        }

}


val HttpHeaders.OAuthClientAttestation: String
    get() = "OAuth-Client-Attestation"

val HttpHeaders.OAuthClientAttestationPop: String
    get() = "OAuth-Client-Attestation-PoP"

val HttpHeaders.OAuthClientAttestationChallenge: String
    get() = "OAuth-Client-Attestation-Challenge"

val HttpHeaders.DPoP: String
    get() = "DPoP"

val HttpHeaders.DPoPNonce: String
    get() = "DPoP-Nonce"
