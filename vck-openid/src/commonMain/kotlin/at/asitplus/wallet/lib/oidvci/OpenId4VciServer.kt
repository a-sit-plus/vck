package at.asitplus.wallet.lib.oidvci

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.openid.ClientNonceResponse
import at.asitplus.openid.CredentialRequestParameters
import at.asitplus.openid.CredentialResponseParameters
import at.asitplus.openid.DisplayProperties
import at.asitplus.openid.IssuerInfo
import at.asitplus.openid.IssuerMetadata
import at.asitplus.openid.JwtVcIssuerMetadata
import at.asitplus.openid.OidcUserInfoExtended
import at.asitplus.openid.OpenIdConstants
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JsonWebKeySet
import at.asitplus.signum.indispensable.josef.JweEncrypted
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.wallet.lib.BodyContentTypes
import at.asitplus.wallet.lib.HttpBody
import at.asitplus.wallet.lib.PreparedHttpResponse
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Issuer
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.validation.StatusListTokenResolver
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation.PLAIN_JWT
import at.asitplus.wallet.lib.data.CredentialRepresentation
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.jsonHttpResponse
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.jws.SignJwtFun
import at.asitplus.wallet.lib.oauth2.RequestInfo
import at.asitplus.wallet.lib.oauth2.ValidatedAccessToken
import at.asitplus.wallet.lib.oidvci.OAuth2Exception.*
import at.asitplus.wallet.lib.validation.KeyAttestationValidator
import at.asitplus.wallet.lib.validation.StatusValidator
import at.asitplus.wallet.sdjwt.HolderKeyBinding
import io.github.aakira.napier.Napier
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlin.jvm.JvmOverloads
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days

/**
 * Server implementation to issue credentials using OID4VCI.
 *
 * Implemented from
 * [OpenID for Verifiable Credential Issuance](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)
 * 1.0 from 2025-09-16.
 */
class OpenId4VciServer @JvmOverloads constructor(
    /** Used to verify the status of key attestations, for the default [proofValidator]. */
    private val statusListTokenResolver: StatusListTokenResolver? = null,
    /** Used to get the user data, and access tokens. */
    private val authorizationService: OAuth2AuthorizationServerAdapter,
    /** Used to actually issue the credential. */
    private val issuer: Issuer,
    /** Key material used to sign credentials in [credential]. */
    private val keyMaterial: Set<KeyMaterial> = setOf(issuer.keyMaterial),
    /** Supported crypto algorithms of the key material used to sign credential in [credential]. */
    private val cryptoAlgorithms: Set<SignatureAlgorithm> = keyMaterial.map { it.signatureAlgorithm }.toSet(),
    /** List of supported credential schemes. */
    private val credentialSchemes: Set<CredentialScheme>,
    /** Used in several fields in [IssuerMetadata], to provide endpoint URLs to clients. */
    internal val publicContext: String = "https://wallet.a-sit.at/credential-issuer",
    /**
     * Used to build [IssuerMetadata.credentialEndpointUrl], i.e. implementers need to forward requests
     * to that URI (which starts with [publicContext]) to [credential].
     */
    private val credentialEndpointPath: String = "/credential",
    /**
     * Used to build [IssuerMetadata.nonceEndpointUrl], i.e. implementers need to forward requests
     * to that URI (which starts with [publicContext]) to [nonceWithDpopNonce].
     */
    private val nonceEndpointPath: String = "/nonce",
    /** Turn on to require key attestation support in the [metadata]. */
    private val requireKeyAttestation: Boolean = false,
    /** Used to verify proof of possession of key material and key attestations in credential requests. */
    private val proofValidator: ProofValidator = ProofValidator(
        publicContext = publicContext,
        requireKeyAttestation = requireKeyAttestation,
        keyAttestationValidator = KeyAttestationValidator(statusValidator = StatusValidator(statusListTokenResolver)),
    ),
    /** Used to provide signed metadata in [signedMetadata]. */
    private val signMetadata: SignJwtFun<JwsHeaderRfc7515, IssuerMetadata> =
        SignJwt(EphemeralKeyWithoutCert.createBlocking(), JwsHeaderCertOrJwk()),
    /** Handles credential request decryption and credential response encryption. */
    private val encryptionService: IssuerEncryptionService = IssuerEncryptionService(),
    /** Maps from/to strings in metadata from/to credential schemes. */
    private val credentialSchemeMapper: CredentialSchemeMapper = DefaultCredentialSchemeMapper(),
    /** Used for [IssuerMetadata.preferredClientStatusPeriod]. */
    private val preferredClientStatusPeriod: Duration? = 31.days,
    /** Used for [IssuerMetadata.displayProperties]. */
    private val displayProperties: Set<DisplayProperties>? = null,
    /** Used for [IssuerMetadata.issuedAt] in [signedMetadata]. */
    private val clock: Clock = Clock.System,
    /**
     * Used for [IssuerMetadata.issuerInfo] in [signedMetadata]: the registration certificate of this provider
     * (ETSI TS 119 472-3 V1.1.1, 4.2.3), which `IssuerMetadataValidator` requires, and [signMetadata] has to sign
     * with the access certificate of this provider (4.2.1).
     */
    private val issuerInfo: List<IssuerInfo>? = null,
) {

    /** Send it converted with [toHttpResponse]. */
    sealed interface CredentialResponse {
        /** Sent as JSON-serialized content with media type `application/json`. */
        data class Plain(val response: CredentialResponseParameters) : CredentialResponse

        /** Sent as JWE-serialized content with media type `application/jwt`. */
        data class Encrypted(val response: JweEncrypted) : CredentialResponse
    }

    /**
     * Lists proof types for every credential that can be bound to a holder key, also if that is optional: the metadata
     * can't express that, as wallets have to send a proof if there are any (OpenID4VCI 1.0, 8.2).
     */
    private val supportedCredentialConfigurations = credentialSchemes.flatMap { scheme ->
        credentialSchemeMapper.map(scheme).map { (identifier, format) ->
            val signedFormat = format.withSupportedSigningAlgorithms(cryptoAlgorithms.toSet())
            identifier to if (scheme.holderKeyBinding == HolderKeyBinding.NONE) signedFormat
            else signedFormat.withSupportedProofTypes(proofValidator.validProofTypes())
        }
    }.toMap()

    /**
     * Send it converted with [toHttpResponse], which sends [response] as the JSON-serialized body, and [dpopNonce] in
     * HTTP header `DPoP-Nonce` when present.
     */
    data class Nonce(
        val response: ClientNonceResponse,
        val dpopNonce: String? = null,
    )

    /**
     * The metadata of this credential issuer, to be served with [metadataHttpResponse], which selects between this
     * and [signedMetadata].
     */
    val metadata: IssuerMetadata by lazy {
        IssuerMetadata(
            issuer = publicContext,
            credentialIssuer = publicContext,
            authorizationServers = setOf(authorizationService.publicContext),
            credentialEndpointUrl = "$publicContext$credentialEndpointPath",
            nonceEndpointUrl = "$publicContext$nonceEndpointPath",
            supportedCredentialConfigurations = supportedCredentialConfigurations,
            credentialResponseEncryption = encryptionService.metadataCredentialResponseEncryption,
            credentialRequestEncryption = encryptionService.metadataCredentialRequestEncryption,
            preferredClientStatusPeriod = preferredClientStatusPeriod,
            displayProperties = displayProperties,
        )
    }

    /**
     * The signed metadata of this credential issuer, to be served with [metadataHttpResponse], which selects between
     * this and [metadata].
     *
     * Implements OID4VCI 1.0, Section 12.2.3, i.e. sets `typ` to [OpenIdConstants.ISSUER_METADATA_JWT_TYPE] and adds
     * the claims `sub` and `iat` to [metadata], and `issuer_info` at the top level of the payload (ETSI TS 119 472-3
     * V1.1.1, ISS-MDATA-REG_CERT-4.2.3-02).
     */
    suspend fun signedMetadata(): KmmResult<JwsCompact<JwsHeaderRfc7515, IssuerMetadata>> = signMetadata(
        OpenIdConstants.ISSUER_METADATA_JWT_TYPE,
        metadata.copy(subject = metadata.credentialIssuer, issuedAt = clock.now(), issuerInfo = issuerInfo),
        IssuerMetadata.serializer(),
    )

    /**
     * The response to serve at the path formed by inserting the string `/.well-known/openid-credential-issuer`
     * (see [OpenIdConstants.WellKnownPaths.CredentialIssuer]) into the Credential Issuer Identifier between the host
     * component and the path component, if any: status 200 with [signedMetadata] as `application/jwt` when the
     * request's `Accept` header [acceptHeader] lists `application/jwt` with a quality not below the one of
     * `application/json`, else [metadata] as `application/json`
     * ([OID4VCI 1.0 12.2.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-12.2.2)).
     * The header `Vary: Accept` tells caches about this selection
     * ([RFC 9110 12.5.5](https://www.rfc-editor.org/rfc/rfc9110#section-12.5.5)).
     */
    suspend fun metadataHttpResponse(acceptHeader: String?): KmmResult<PreparedHttpResponse> = catching {
        val signed = acceptsSignedMetadata(acceptHeader)
        Napier.i("metadataHttpResponse: signed=$signed")
        Napier.v { "metadataHttpResponse: accept=$acceptHeader" }
        if (signed) {
            PreparedHttpResponse(
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.Vary, HttpHeaders.Accept),
                body = HttpBody(BodyContentTypes.Jwt, signedMetadata().getOrThrow().toString()),
            )
        } else {
            jsonHttpResponse(metadata) { append(HttpHeaders.Vary, HttpHeaders.Accept) }
        }
    }

    /**
     * Metadata about the credential issuer in
     * [SD-JWT VC](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/)
     *
     * Issuers publishing JWT VC Issuer Metadata MUST make a JWT VC Issuer Metadata configuration available at the
     * location formed by inserting the well-known string `/.well-known/jwt-vc-issuer` (see
     * [OpenIdConstants.WellKnownPaths.JwtVcIssuer]) between the host component and the path component (if
     * any) of the `iss` claim value in the JWT. The iss MUST be a case-sensitive URL using the HTTPS scheme that
     * contains scheme, host and, optionally, port number and path components, but no query or fragment components.
     */
    val jwtVcMetadata: JwtVcIssuerMetadata by lazy {
        JwtVcIssuerMetadata(
            issuer = publicContext,
            jsonWebKeySet = JsonWebKeySet(keyMaterial.map { it.jsonWebKey }.toSet())
        )
    }

    /**
     * Provides a fresh nonce for credential proofs and a DPoP nonce for DPoP proofs.
     * Requests from the client are HTTP POST. Send the result converted with [toHttpResponse].
     */
    suspend fun nonceWithDpopNonce(): KmmResult<Nonce> = catching {
        Napier.i("nonceWithDpopNonce")
        Nonce(proofValidator.nonce(), authorizationService.getDpopNonce())
            .also { Napier.v { "nonceWithDpopNonce: $it" } }
    }

    /**
     * Verifies the [authorizationHeader] to contain a token from [authorizationService],
     * verifies the proof sent by the client (must contain a nonce sent from [authorizationService]),
     * and issues credentials to the client by calling [credentialDataProvider], one for each key proven.
     *
     * Issues one credential without a holder key if the request contains no proof, and the
     * [CredentialScheme.holderKeyBinding] of the requested credential is not [HolderKeyBinding.REQUIRED]. Fails for a
     * request with a proof if it is [HolderKeyBinding.NONE]. W3C VCs always need a proof.
     *
     * Send the result converted with [toHttpResponse].
     *
     * @param authorizationHeader value of HTTP header `Authorization` sent by the client, with all prefixes
     * @param params Parameters the client sent in the HTTP body, either JSON serialized or as a string,
     * see [WalletService.CredentialRequest.parse]
     * @param credentialDataProvider Extract data from the authenticated user and prepares it for issuing
     * @param request information about the HTTP request the client has made, to validate authentication
     *
     * @return If the result is an instance of [OAuth2Exception], send it converted with
     * [at.asitplus.wallet.lib.oauth2.toResourceServerHttpResponse], passing [authorizationHeader]
     */
    suspend fun credential(
        authorizationHeader: String,
        params: OpenId4VciClient.CredentialRequest,
        credentialDataProvider: CredentialDataProviderFun,
        request: RequestInfo? = null,
    ): KmmResult<CredentialResponse> = catching {
        credentialInternal(
            authorizationHeader = authorizationHeader,
            request = params.decryptIfNeeded(),
            credentialDataProvider = credentialDataProvider,
            requestInfo = request,
            hasBeenEncrypted = params is OpenId4VciClient.CredentialRequest.Encrypted,
        ).getOrThrow()
    }

    private suspend fun OpenId4VciClient.CredentialRequest.decryptIfNeeded() = when (this) {
        is OpenId4VciClient.CredentialRequest.Plain -> request
        is OpenId4VciClient.CredentialRequest.Encrypted -> encryptionService.decrypt(request).getOrThrow()
    }

    private suspend fun credentialInternal(
        authorizationHeader: String,
        request: CredentialRequestParameters,
        credentialDataProvider: CredentialDataProviderFun,
        requestInfo: RequestInfo? = null,
        hasBeenEncrypted: Boolean = false,
    ): KmmResult<CredentialResponse> = catching {
        Napier.i(
            "credential: credential_identifier=${request.credentialIdentifier}, " +
                    "credential_configuration_id=${request.credentialConfigurationId}, encrypted=$hasBeenEncrypted"
        )
        Napier.v { "credential: $request with authorization $authorizationHeader" }
        encryptionService.validateRequestEncryption(request, hasBeenEncrypted)
        val validated = authorizationService.validateAccessToken(authorizationHeader, requestInfo).getOrThrow()
        request.validateAgainstToken(validated)
        val userInfo = validated.userInfoExtended
            ?: loadUserInfo(authorizationHeader, requestInfo)
        val (scheme, representation) = request.extractCredentialRepresentation()
        val responseParameters = request.holderKeys(scheme, representation).map { subjectPublicKey ->
            issuer.issueCredential(
                credentialDataProvider(
                    CredentialDataProviderInput(
                        userInfo = userInfo,
                        subjectPublicKey = subjectPublicKey,
                        credentialScheme = scheme,
                        credentialRepresentation = representation,
                    )
                ).getOrElse {
                    throw CredentialRequestDenied("No credential from provider", it)
                }.also {
                    if ((it.subjectPublicKey == null) != (subjectPublicKey == null))
                        throw CredentialRequestDenied("Holder key binding of credential from provider is not as requested")
                }
            ).getOrElse {
                throw CredentialRequestDenied("No credential from issuer", it)
            }
        }.also {
            Napier.i("credential: issues ${it.size} credential(s)")
            Napier.v { "credential: issues $it" }
        }.toCredentialResponseParameters()
        encryptionService.encryptResponse(responseParameters, request)
    }

    /** The holder keys to issue credentials for, one for each: `null` for a credential without a holder key. */
    private suspend fun CredentialRequestParameters.holderKeys(
        scheme: CredentialScheme,
        representation: CredentialRepresentation,
    ): Collection<PublicKey?> {
        // W3C VCs are always bound to a holder key, see CredentialScheme.holderKeyBinding
        val binding = if (representation == PLAIN_JWT) HolderKeyBinding.REQUIRED else scheme.holderKeyBinding
        return when {
            binding == HolderKeyBinding.REQUIRED -> proofValidator.validateProofExtractSubjectPublicKeys(this)
            proofs == null -> listOf(null)
            binding == HolderKeyBinding.NONE ->
                throw InvalidCredentialRequest("proofs must not be set, as the credential is not bound to a holder key")

            else -> proofValidator.validateProofExtractSubjectPublicKeys(this)
        }
    }

    private suspend fun loadUserInfo(
        authorizationHeader: String,
        request: RequestInfo?,
    ): OidcUserInfoExtended = authorizationService.getUserInfo(
        authorizationHeader = authorizationHeader,
        httpRequest = request
    ).getOrThrow().let {
        OidcUserInfoExtended.fromJsonObject(it).getOrThrow()
    }

    private fun CredentialRequestParameters.validateAgainstToken(
        token: ValidatedAccessToken,
    ) {
        if (token.authorizationDetails != null) {
            if (credentialIdentifier == null)
                throw InvalidCredentialRequest("credential_identifier expected to be set")
            if (credentialConfigurationId != null)
                throw InvalidCredentialRequest("credential_configuration_id must not be set when credential_identifier is set")
            if (!token.validCredentialIdentifiers.contains(credentialIdentifier))
                throw InvalidToken("credential_identifier $credentialIdentifier not granted by access token")
                    .also { Napier.v { "credential: credential_identifier $credentialIdentifier not in $token" } }
        } else if (token.scope != null) {
            if (credentialConfigurationId == null)
                throw InvalidCredentialRequest("credential_configuration_id expected to be set")
            if (credentialIdentifier != null)
                throw InvalidCredentialRequest("credential_identifier must not be set when credential_configuration_id is set")
            val configurationScope = metadata.supportedCredentialConfigurations[credentialConfigurationId!!]?.scope
                ?: throw InvalidCredentialRequest("credential_configuration_id $credentialConfigurationId not supported")
            val requested = configurationScope.split(" ").filter(String::isNotBlank).toSet()
            val granted = token.scope.orEmpty().split(" ").filter(String::isNotBlank).toSet()
            if (!granted.containsAll(requested))
                throw InvalidToken("credential_configuration_id $credentialConfigurationId not granted by access token")
                    .also { Napier.v { "credential: scopes $requested of $credentialConfigurationId not in $token" } }
        } else {
            throw InvalidToken("Neither scope nor authorization details stored for access token")
        }
    }


    private fun CredentialRequestParameters.extractCredentialRepresentation()
            : Pair<CredentialScheme, CredentialRepresentation> =
        credentialIdentifier?.let {
            credentialSchemeMapper.decodeFromCredentialIdentifier(it)
                ?: throw UnknownCredentialIdentifier(it)
        } ?: credentialConfigurationId?.let {
            extractFromCredentialConfigurationId(it)
                ?: throw UnknownCredentialConfiguration(it)
        } ?: throw InvalidCredentialRequest("Neither credential_identifier nor credential_configuration_id set")

    private fun extractFromCredentialConfigurationId(
        credentialConfigurationId: String,
    ): Pair<CredentialScheme, CredentialRepresentation>? =
        supportedCredentialConfigurations[credentialConfigurationId]?.let {
            credentialSchemeMapper.decodeFromCredentialIdentifier(credentialConfigurationId)
        }

}
