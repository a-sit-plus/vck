package at.asitplus.wallet.lib.openid

import at.asitplus.iso.sha256
import at.asitplus.openid.OpenIdConstants
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.x500.DNSName
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwtPayloadVerifierAttestation
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlin.coroutines.cancellation.CancellationException

/**
 * Represents the OpenID client identifier scheme used to validate verifier identity.
 * Use to select the client-id flavor (redirect URI, X.509, attestation) and derive IDs/URIs accordingly.
 */
sealed class ClientIdScheme(
    val scheme: OpenIdConstants.ClientIdScheme,
    val clientIdWithoutPrefix: String,
    val redirectUri: String,
) {

    @Deprecated("Removed, we're always using clientId")
    val issuerUri: String? = null

    val clientId: String
        get() = when (scheme) {
            OpenIdConstants.ClientIdScheme.PreRegistered -> clientIdWithoutPrefix
            else -> scheme.prefix + clientIdWithoutPrefix
        }

    /**
     * This Client Identifier Scheme allows the Verifier to authenticate using a JWT that is bound to a certain
     * public key. When the Client Identifier Scheme is `verifier_attestation`, the Client Identifier MUST equal
     * the `sub` claim value in the Verifier attestation JWT. The request MUST be signed with the private key
     * corresponding to the public key in the `cnf` claim in the Verifier attestation JWT. This serves as proof of
     * possession of this key. The Verifier attestation JWT MUST be added to the `jwt` JOSE Header of the request
     * object. The Wallet MUST validate the signature on the Verifier attestation JWT. The `iss` claim value of the
     * Verifier Attestation JWT MUST identify a party the Wallet trusts for issuing Verifier Attestation JWTs.
     * If the Wallet cannot establish trust, it MUST refuse the request. If the issuer of the Verifier Attestation
     * JWT adds a `redirect_uris` claim to the attestation, the Wallet MUST ensure the `redirect_uri` request
     * parameter value exactly matches one of the `redirect_uris` claim entries. All Verifier metadata other than
     * the public key MUST be obtained from the `client_metadata` parameter.
     */
    class VerifierAttestation(
        val attestationJwt: JwsCompact<JwsHeaderRfc7515, JwtPayloadVerifierAttestation>,
        redirectUri: String,
    ) : ClientIdScheme(
        scheme = OpenIdConstants.ClientIdScheme.VerifierAttestation,
        clientIdWithoutPrefix = attestationJwt.payload.subject!!,
        redirectUri = redirectUri,
    ) {

        init {
            require(redirectUri.contains(":/")) {
                "Redirect URI must contain a scheme and a host"
            }
        }
    }

    /**
     * When the Client Identifier Scheme is `x509_san_dns`, the Client Identifier MUST be a DNS name and match a
     * `dNSName` Subject Alternative Name (SAN) [RFC5280](https://datatracker.ietf.org/doc/html/rfc5280) entry in the
     * leaf certificate passed with the request. The request MUST be signed with the private key corresponding to the
     * public key in the leaf X.509 certificate of the certificate chain added to the request in the `x5c` JOSE
     * header [RFC7515](https://datatracker.ietf.org/doc/html/rfc7515) of the signed request object.
     *
     * The Wallet MUST validate the signature and the trust chain of the X.509 certificate.
     * All Verifier metadata other than the public key MUST be obtained from the `client_metadata` parameter.
     * If the Wallet can establish trust in the Client Identifier authenticated through the certificate, e.g.
     * because the Client Identifier is contained in a list of trusted Client Identifiers, it may allow the client
     * to freely choose the `redirect_uri` value. If not, the FQDN of the `redirect_uri` value MUST match the
     * Client Identifier.
     */
    class CertificateSanDns(
        val chain: CertificateChain,
        clientIdDnsName: String,
        redirectUri: String,
    ) : ClientIdScheme(
        scheme = OpenIdConstants.ClientIdScheme.X509SanDns,
        clientIdWithoutPrefix = clientIdDnsName,
        redirectUri = redirectUri,
    ) {

        init {
            require(
                chain.first().tbsCertificate.subjectAlternativeNames?.generalNames.orEmpty()
                    .any { it is DNSName && it.value == clientIdDnsName }
            ) {
                "Client Identifier $clientIdDnsName not in DNS names in leaf certificate"
            }
        }
    }

    /**
     * When the Client Identifier Prefix is `x509_hash`, the original Client Identifier (the part without the
     * `x509_hash:` prefix) MUST be a hash and match the hash of the leaf certificate passed with the request.
     * The request MUST be signed with the private key corresponding to the public key in the leaf X.509 certificate
     * of the certificate chain added to the request in the `x5c` JOSE header parameter
     * [RFC 7515](https://datatracker.ietf.org/doc/html/rfc7515) of the signed request object. The value of
     * `x509_hash` is the base64url encoded value of the SHA-256 hash of the DER-encoded X.509 certificate.
     * The Wallet MUST validate the signature and the trust chain of the X.509 leaf certificate.
     * All Verifier metadata other than the public key MUST be obtained from the `client_metadata` parameter.
     * Example Client Identifier: `x509_hash:Uvo3HtuIxuhC92rShpgqcT3YXwrqRxWEviRiA0OZszk`.
     */
    class CertificateHash private constructor(
        val chain: CertificateChain,
        redirectUri: String,
        hash: String,
    ) : ClientIdScheme(
        scheme = OpenIdConstants.ClientIdScheme.X509Hash,
        clientIdWithoutPrefix = hash,
        redirectUri = redirectUri,
    ) {
        companion object {
            /** Hashing suspends, so the client identifier is computed here instead of in a constructor. */
            @Throws(Throwable::class, CancellationException::class)
            suspend operator fun invoke(
                chain: CertificateChain,
                redirectUri: String,
            ) = CertificateHash(
                chain = chain,
                redirectUri = redirectUri,
                hash = chain.first().asn1.toDer().sha256().encodeToString(Base64UrlStrict),
            )
        }
    }

    /**
     * This value indicates that the Verifier's Redirect URI (or Response URI when Response Mode `direct_post` is
     * used) is also the value of the Client Identifier. The Authorization Request MUST NOT be signed.
     * The Verifier MAY omit the `redirect_uri` Authorization Request parameter (or `response_uri` when Response
     * Mode `direct_post` is used). All Verifier metadata parameters MUST be passed using the `client_metadata`
     * parameter.
     */
    class RedirectUri(
        redirectUri: String,
    ) : ClientIdScheme(
        scheme = OpenIdConstants.ClientIdScheme.RedirectUri,
        clientIdWithoutPrefix = redirectUri,
        redirectUri = redirectUri,
    ) {

        init {
            require(redirectUri.contains(":/")) {
                "Redirect URI must contain a scheme and a host"
            }
        }
    }

    /**
     *  This value represents the RFC6749 default behavior, i.e., the Client Identifier needs to be known to the
     *  Wallet in advance of the Authorization Request. The Verifier metadata is obtained using RFC7591 or through
     *  out-of-band mechanisms.
     */
    class PreRegistered(
        clientId: String,
        redirectUri: String,
    ) : ClientIdScheme(
        scheme = OpenIdConstants.ClientIdScheme.PreRegistered,
        clientIdWithoutPrefix = clientId,
        redirectUri = redirectUri,
    ) {

        @Deprecated("Use constructor without issuerUri, we're always using clientId")
        constructor(
            clientId: String,
            redirectUri: String,
            /** Optional parameter, to be used as `iss` for signed authorization requests */
            issuerUri: String? = null
        ) : this(clientId, redirectUri)

        init {
            require(!clientId.contains(":")) {
                "Client ID must not contain a scheme"
            }
            require(redirectUri.contains(":/")) {
                "Redirect URI must contain a scheme and a host"
            }
        }
    }
}
