package at.asitplus.wallet.lib.rqes

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.crypto.X509AlgorithmIdentifier
import at.asitplus.catching
import at.asitplus.csc.api.CredentialInfo
import at.asitplus.csc.api.Hashes
import at.asitplus.csc.api.QtspSignatureRequest
import at.asitplus.csc.api.SignHashRequestParameters
import at.asitplus.csc.api.collection_entries.CertificateParameters
import at.asitplus.csc.api.collection_entries.DocumentDigest
import at.asitplus.csc.api.collection_entries.DocumentLocation
import at.asitplus.csc.api.collection_entries.KeyParameters
import at.asitplus.csc.api.collection_entries.OAuthDocumentDigest
import at.asitplus.csc.datamodel.basic.ConformanceLevel
import at.asitplus.csc.datamodel.basic.SignatureFormat
import at.asitplus.csc.datamodel.basic.SignatureQualifier
import at.asitplus.csc.datamodel.basic.SignedEnvelopeProperty
import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.AuthorizationDetails
import at.asitplus.openid.CscAuthorizationDetails
import at.asitplus.openid.TokenRequestParameters
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.wallet.lib.oauth2.OAuth2Client
import at.asitplus.wallet.lib.rqes.RqesWalletService.SigningCredential
import com.benasher44.uuid.uuid4
import io.github.aakira.napier.Napier

/**
 * Wallet service that implements generation of all data classes necessary
 * to successfully end-end a remote signature creation request by a driving application
 * This class focuses on the POTENTIAL UC5 wallet use case and
 * as such currently only supports `signHash`.
 * The originally specified handling of transaction data has been removed and
 * as noted in 'D3.1: UC Specification - v3' has been replaced with the now favored
 * OpenID4VP specification
 * `signDoc` is out of testing scope for now but may be added later
 */
class RqesWalletService(
    private val clientId: String = "https://wallet.a-sit.at/app",
    private val redirectUrl: String = "$clientId/callback",
    private val oauth2Client: OAuth2Client = OAuth2Client(
        clientId = clientId,
        redirectUrl = redirectUrl,
    ),
) {
    data class SignatureProperties(
        val signatureQualifier: SignatureQualifier = SignatureQualifier.EU_EIDAS_QES,
        val signatureFormat: SignatureFormat = SignatureFormat.PADES,
        val conformanceLevel: ConformanceLevel = ConformanceLevel.ADESBB,
        val signedEnvelopeProperty: SignedEnvelopeProperty? = null,
    )

    data class SigningCredential(
        val credentialId: String,
        val certificates: List<Certificate>,
        val supportedSigningAlgorithms: List<SignatureAlgorithm>,
    )

    enum class RqesOauthScope(val value: String) {
        SERVICE("service"),
        CREDENTIAL("credential"),
    }

    /**
     * Here [OAuthDocumentDigest.hash] is the DTBS/R and will be hashed again with [hashAlgorithm]
     */
    suspend fun getCscAuthenticationDetails(
        signingCredential: SigningCredential,
        @Suppress("DEPRECATION") documentDigests: Collection<OAuthDocumentDigest>,
        hashAlgorithm: Digest,
        documentLocation: Collection<DocumentLocation>? = null,
        signatureProperties: SignatureProperties = SignatureProperties(),
    ): AuthorizationDetails = CscAuthorizationDetails(
        credentialID = signingCredential.credentialId,
        signatureQualifier = signatureProperties.signatureQualifier,
        hashAlgorithmOid = hashAlgorithm.asn1.toRepresentation().oid,
        documentDigests = documentDigests,
        documentLocations = documentLocation
    )

    suspend fun getCscDocumentDigests(
        @Suppress("DEPRECATION") documentDigests: Collection<OAuthDocumentDigest>,
        signatureAlgorithm: SignatureAlgorithm,
        signatureProperties: SignatureProperties = SignatureProperties(),
    ): DocumentDigest = DocumentDigest(
        hashes = documentDigests.map { it.hash },
        signatureFormat = signatureProperties.signatureFormat,
        conformanceLevel = signatureProperties.conformanceLevel,
        signAlgoOid = signatureAlgorithm.asn1.toRepresentation().oid,
        signedEnvelopeProperty = signatureProperties.signedEnvelopeProperty
    )

    /**
     * CSC API v2.0.0.2
     * Authorization to access `/credentials/info` and `/credentials/list` endpoints
     */
    suspend fun createServiceAuthenticationRequest(
        redirectUrl: String = this.redirectUrl,
        optionalParameters: OAuth2RqesParameters.Optional? = null,
    ): AuthenticationRequestParameters = oauth2Client.createAuthRequest(
        state = uuid4().toString(),
        scope = RqesOauthScope.SERVICE.value,
    ).enrichAuthRequest(
        redirectUrl = redirectUrl,
        optionalParameters = optionalParameters
    ).also {
        Napier.i("createServiceAuthenticationRequest: redirect_uri=$redirectUrl")
        Napier.v { "createServiceAuthenticationRequest: $it" }
    }

    /**
     * CSC API v2.0.0.2
     * Authorization to access `/credentials/signHash` and `/credentials/signDoc` endpoints
     */
    suspend fun createCredentialAuthenticationRequest(
        signingCredential: SigningCredential,
        @Suppress("DEPRECATION") documentDigests: Collection<OAuthDocumentDigest>,
        redirectUrl: String = this.redirectUrl,
        hashAlgorithm: Digest,
        optionalParameters: OAuth2RqesParameters.Optional? = null,
        documentLocation: Collection<DocumentLocation>? = null,
        signatureProperties: SignatureProperties = SignatureProperties(),
    ): AuthenticationRequestParameters = oauth2Client.createAuthRequest(
        state = uuid4().toString(),
        authorizationDetails = setOf(
            getCscAuthenticationDetails(
                signingCredential = signingCredential,
                documentDigests = documentDigests,
                hashAlgorithm = hashAlgorithm,
                documentLocation = documentLocation,
                signatureProperties = signatureProperties,
            )
        )
    ).enrichAuthRequest(
        redirectUrl = redirectUrl,
        optionalParameters = optionalParameters
    ).also {
        Napier.i(
            "createCredentialAuthenticationRequest: credential_id=${signingCredential.credentialId}, " +
                    "document_digests=${documentDigests.size}, redirect_uri=$redirectUrl"
        )
        Napier.v { "createCredentialAuthenticationRequest: $it" }
    }

    suspend fun createOAuth2TokenRequest(
        state: String,
        authorization: OAuth2Client.AuthorizationForToken,
        authorizationDetails: Set<AuthorizationDetails>? = null,
    ): TokenRequestParameters = oauth2Client.createTokenRequestParameters(
        state = state,
        authorization = authorization,
        authorizationDetails = authorizationDetails,
    ).also {
        Napier.i("createOAuth2TokenRequest: grant_type=${it.grantType}")
        Napier.v { "createOAuth2TokenRequest: $it" }
    }

    suspend fun createSignHashRequestParameters(
        signingCredential: SigningCredential,
        dtbsr: Hashes,
        sad: String,
        signatureAlgorithm: SignatureAlgorithm,
    ): QtspSignatureRequest = signingCredential.let {
        require(it.supportedSigningAlgorithms.any { supported -> supported.equalsCryptographically(signatureAlgorithm) })
        Napier.i("createSignHashRequestParameters: credential_id=${it.credentialId}, hashes=${dtbsr.size}")
        Napier.v { "createSignHashRequestParameters: sad=$sad, signature_algorithm=$signatureAlgorithm" }
        SignHashRequestParameters(
            credentialId = it.credentialId,
            sad = sad,
            hashes = dtbsr,
            signAlgoOid = signatureAlgorithm.asn1.toRepresentation().oid,
        )
    }
}

private suspend fun AuthenticationRequestParameters.enrichAuthRequest(
    redirectUrl: String?,
    requiredParameters: OAuth2RqesParameters.CredentialRequired? = null,
    optionalParameters: OAuth2RqesParameters.Optional? = null,
): AuthenticationRequestParameters = this.copy(
    redirectUrl = redirectUrl,
    lang = optionalParameters?.lang,
    credentialID = requiredParameters?.credentialID,
    signatureQualifier = requiredParameters?.signatureQualifier,
    numSignatures = requiredParameters?.numSignatures,
    hashes = requiredParameters?.hashes,
    hashAlgorithmOid = requiredParameters?.hashAlgorithmOid,
    description = optionalParameters?.description,
    accountToken = optionalParameters?.accountToken,
    clientData = optionalParameters?.clientData,
)

@Throws(IllegalArgumentException::class)
fun CredentialInfo.toSigningCredential(): SigningCredential {
    require(this.credentialID != null) {
        "credentialID must not be null (Required by SignHashRequestParameters)"
    }

    with(this.certParameters) {
        require(this != null) { "Certificate parameters must not be null" }
        require(!this.certificates.isNullOrEmpty()) { "Signing Certificate chain must not be null or empty" }
        this.status?.let { status ->
            require(status == CertificateParameters.CertStatus.VALID) { "Signing Certificate status must be valid" }
        }
    }

    with(this.keyParameters) {
        require(status == KeyParameters.KeyStatusOptions.ENABLED) { "Signing key parameters must be enabled" }
    }

    val signingAlgos = this.keyParameters.algo
        .mapNotNull { oid ->
            catching { SignatureAlgorithm.fromAsn1(X509AlgorithmIdentifier(oid, null as Asn1Element?)) }.getOrNull()
                ?.takeIf { it !is SignatureAlgorithm.Unknown }
        }

    require(signingAlgos.isNotEmpty()) { "Supported signing algorithms must not be null or empty" }

    return SigningCredential(
        credentialId = this.credentialID!!,
        certificates = this.certParameters!!.certificates!!,
        supportedSigningAlgorithms = signingAlgos,
    )
}