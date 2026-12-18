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

    /**
     * Value of the header `DPoP` (RFC 9449). The value of the header is a JSON Web Token (JWT). `null` if it is
     * absent, present more than once, or can not be decoded, see [decodeDpop].
     */
    val dpop: JwsCompact<JwsHeaderRfc7515, JwtPayloadDpop>?
        get() = decodeDpop().getOrNull()

    /**
     * Value of the header `OAuth-Client-Attestation` (OAuth 2.0 Attestation-Based Client Authentication).
     * A JWT that conforms to the structure and syntax as defined in Section 4. `null` if it is absent, present more
     * than once, or can not be decoded, see [decodeClientAttestation].
     */
    val clientAttestation: JwsCompact<JwsHeaderRfc7515, JwtPayloadClientAttestation>?
        get() = decodeClientAttestation().getOrNull()

    /**
     * Value of the header `OAuth-Client-Attestation-PoP` (OAuth 2.0 Attestation-Based Client Authentication).
     * A JWT that adheres to the structure and syntax as defined in Section 5.1. `null` if it is absent, present more
     * than once, or can not be decoded, see [decodeClientAttestationPop].
     */
    val clientAttestationPop: JwsCompact<JwsHeaderRfc7515, JwtPayloadClientAttestationPop>?
        get() = decodeClientAttestationPop().getOrNull()

    /** [dpop], `null` if the header is absent, or a failure if it is present more than once or can not be decoded. */
    internal fun decodeDpop(): Result<JwsCompact<JwsHeaderRfc7515, JwtPayloadDpop>?> =
        headers.decodeSingletonJwt(HttpHeaders.DPoP)

    /** [clientAttestation], `null` if the header is absent, or a failure as in [decodeDpop]. */
    internal fun decodeClientAttestation(): Result<JwsCompact<JwsHeaderRfc7515, JwtPayloadClientAttestation>?> =
        headers.decodeSingletonJwt(HttpHeaders.OAuthClientAttestation)

    /** [clientAttestationPop], `null` if the header is absent, or a failure as in [decodeDpop]. */
    internal fun decodeClientAttestationPop(): Result<JwsCompact<JwsHeaderRfc7515, JwtPayloadClientAttestationPop>?> =
        headers.decodeSingletonJwt(HttpHeaders.OAuthClientAttestationPop)

    /**
     * Reads and decodes the value of `headerName`, which has to be present exactly once, `null` if it is absent. A
     * JWT that lacks a claim its payload type requires does not decode.
     */
    private inline fun <reified P> Headers?.decodeSingletonJwt(
        headerName: String,
    ): Result<JwsCompact<JwsHeaderRfc7515, P>?> = catchingUnwrapped {
        this?.getAll(headerName)?.single()?.let { JwsCompact<JwsHeaderRfc7515, P>(it) }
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
