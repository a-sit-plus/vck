package at.asitplus.wallet.lib.openid

import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VpRequest
import at.asitplus.wallet.lib.jws.decodeProtectedHeader
import at.asitplus.wallet.lib.jws.parseCertificateChain
import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.AuthenticationResponseParameters
import at.asitplus.openid.JarRequestParameters
import at.asitplus.openid.OAuth2AuthorizationServerMetadata
import at.asitplus.openid.OpenIdConstants
import at.asitplus.openid.OpenIdConstants.ClientIdScheme
import at.asitplus.openid.OpenIdConstants.Errors.INVALID_REQUEST
import at.asitplus.openid.OpenIdConstants.VP_TOKEN
import at.asitplus.openid.RequestObjectParameters
import at.asitplus.openid.RequestParameters
import at.asitplus.openid.RequestParametersFrom
import at.asitplus.openid.SignatureRequestParameters
import at.asitplus.openid.SupportedAlgorithmsContainerIso
import at.asitplus.openid.SupportedAlgorithmsContainerJwt
import at.asitplus.openid.SupportedAlgorithmsContainerSdJwt
import at.asitplus.openid.VpFormatsSupported
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JsonWebKeySet
import at.asitplus.signum.indispensable.josef.JweAlgorithm
import at.asitplus.signum.indispensable.josef.JweEncryption
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.wallet.lib.agent.DCQLMatchingResult
import at.asitplus.wallet.lib.agent.DEFAULT_SIGNATURE_ALGORITHM
import at.asitplus.wallet.lib.agent.EphemeralEncryptionKeyService
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Holder
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.IsoDeviceRetrievalMatchingResult
import at.asitplus.wallet.lib.agent.PresentationResponseParameters.DCQLParameters
import at.asitplus.wallet.lib.agent.PresentationResponseParameters.DeviceRetrievalParameters
import at.asitplus.wallet.lib.agent.RandomSource
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import at.asitplus.wallet.lib.agent.filterCredentials
import at.asitplus.wallet.lib.agent.toDefaultCredentialPresentation
import at.asitplus.wallet.lib.agent.toEncryptionJsonWebKey
import at.asitplus.wallet.lib.data.CredentialPresentation
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.jws.EncryptJwe
import at.asitplus.wallet.lib.jws.EncryptJweFun
import at.asitplus.wallet.lib.jws.SUPPORTED_JWE_ENCRYPTION_ALGORITHMS
import at.asitplus.wallet.lib.oidvci.OAuth2Error
import at.asitplus.wallet.lib.oidvci.OAuth2Exception
import at.asitplus.wallet.lib.oidvci.OAuth2Exception.AccessDenied
import at.asitplus.wallet.lib.oidvci.OAuth2Exception.InvalidRequest
import at.asitplus.wallet.lib.utils.DefaultMapStore
import at.asitplus.wallet.lib.utils.MapStore
import at.asitplus.wallet.lib.validation.RelyingPartyValidator
import at.asitplus.wallet.lib.validation.RequestObjectChecks
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.firstRejection
import com.benasher44.uuid.uuid4
import io.github.aakira.napier.Napier
import kotlin.jvm.JvmOverloads
import at.asitplus.wallet.lib.agent.CredentialMatchingResult as HolderCredentialMatchingResult

/**
 * Combines Verifiable Presentations with OAuth 2.0.
 * Implements [OpenID4VP](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) (1.0, 2025-07-09).
 *
 * The verifier (see [OpenId4VpVerifier]) creates the Authentication Request,
 * we can parse and validate it in [startAuthorizationResponsePreparation],
 * show the information to the user,
 * and create the response in [finalizeAuthorizationResponse], and send it back to the verifier.
 *
 * This class sends no HTTP requests: wallets fetch a request object passed by reference, and post responses to the
 * verifier, with [OpenId4VpProtocolClient], which returns [at.asitplus.wallet.lib.HttpExchange]s for any HTTP stack.
 */
class OpenId4VpHolder @JvmOverloads constructor(
    /** Holds the credentials and creates the verifiable presentation. */
    private val holder: Holder = HolderAgent(
        holderKeyResolver = HolderKeyResolver.single(EphemeralKeyWithoutCert.createBlocking()),
    ),
    /** Encrypts the authn response to the verifier, if this has been requested. */
    private val encryptJarm: EncryptJweFun = EncryptJwe(),
    /**
     * Advertised in [metadata] as the algorithms we verify: those of request objects, and of the issuer signatures of
     * credentials (`sd-jwt_alg_values`, `issuerauth_alg_values` and `alg_values`). See [holderKeyAlgorithms] for the
     * ones we sign with.
     */
    private val supportedAlgorithms: Set<SignatureAlgorithm> = setOf(DEFAULT_SIGNATURE_ALGORITHM),
    /** Advertised as `issuer` in [metadata]. */
    private val clientId: String = "https://wallet.a-sit.at/",
    /** Advertised as `authorization_endpoint` in [metadata]. */
    private val authorizationEndpoint: String = "openid4vp:",
    /** Stores our nonce used when fetching authn requests using POST. */
    private val walletNonceMapStore: MapStore<String, String> = DefaultMapStore(),
    /** Source for random bytes, i.e., nonces for encrypted responses. */
    private val randomSource: RandomSource = RandomSource.Secure,
    /** Callback to load encryption keys for pre-registered clients. */
    private val lookupJsonWebKeysForClient: (JsonWebKeyLookupInput) -> JsonWebKeySet? = { null },
    /**
     * Supplies the allowed schemes for origins received with OpenID4VP DC API requests.
     * Values may be normal URI scheme names or a specific platform-origin prefix. The provider
     * is invoked for every request so applications can update their policy at runtime.
     */
    private val allowedDcApiOriginSchemes: suspend () -> Set<String> = { DEFAULT_ALLOWED_DC_API_ORIGIN_SCHEMES },
    /** Set to accept encrypted authorization requests fetched with a POST (when RP supports that). */
    private val ephemeralEncryptionKeyService: EphemeralEncryptionKeyService? = null,
    /** Advertised in `wallet_metadata` to encrypt authorization requests, see [ephemeralEncryptionKeyService]. */
    private val supportedJweEncryptionAlgorithms: Set<JweEncryption> = SUPPORTED_JWE_ENCRYPTION_ALGORITHMS,
    /** Set to reject a plain request object we have fetched with POST (when RP supports that) */
    private val requireEncryptedRequests: Boolean = false,
    /**
     * Validates the relying party behind requests: its access certificate (WRPAC), which signs requests using
     * the client identifier prefixes `x509_hash` and `x509_san_dns`, and the registration certificates (WRPRC)
     * a request carries, see [RelyingPartyValidator]. Configure it with the anchors of the WRPAC and WRPRC
     * providers; without them, trust in relying parties is blocked.
     */
    private val relyingPartyValidator: RelyingPartyValidator = RelyingPartyValidator(),
    /**
     * Advertised in [metadata] as the algorithms of our holder keys, which sign the proofs of possession
     * (`kb-jwt_alg_values`, `deviceauth_alg_values` and `alg_values`). Defaults to [supportedAlgorithms].
     *
     * ML-DSA-65 and ML-DSA-87 (RFC 9964) are standardized for the key binding JWT of an SD-JWT VC only: ISO/IEC
     * 18013-5 approves no ML-DSA algorithm for the device signature of an mdoc, and the `did:key` multicodecs of
     * ML-DSA keys, which bind a VC-JWT, are a draft.
     */
    private val holderKeyAlgorithms: Set<SignatureAlgorithm> = supportedAlgorithms,
) {

    init {
        require(!requireEncryptedRequests || ephemeralEncryptionKeyService != null) {
            "requireEncryptedRequests needs an ephemeralEncryptionKeyService to advertise a key with"
        }
    }

    companion object {
        const val HTTPS_ORIGIN_SCHEME = "https"
        const val ANDROID_APK_KEY_HASH_ORIGIN_SCHEME = "android:apk-key-hash"
        val DEFAULT_ALLOWED_DC_API_ORIGIN_SCHEMES: Set<String> = setOf(
            HTTPS_ORIGIN_SCHEME,
            ANDROID_APK_KEY_HASH_ORIGIN_SCHEME,
        )
    }

    data class JsonWebKeyLookupInput(
        val clientId: String?
    )

    private val supportedJwsAlgorithms = supportedAlgorithms.jwsIdentifiers()
    private val supportedCoseAlgorithms = supportedAlgorithms.coseValues()
    private val holderKeyJwsAlgorithms = holderKeyAlgorithms.jwsIdentifiers()
    private val holderKeyCoseAlgorithms = holderKeyAlgorithms.coseValues()

    private fun Set<SignatureAlgorithm>.jwsIdentifiers() =
        mapNotNull { catchingUnwrapped { it.toJwsAlgorithm() }.getOrNull()?.identifier }.toSet()

    private fun Set<SignatureAlgorithm>.coseValues() =
        mapNotNull { catchingUnwrapped { it.toCoseAlgorithm() }.getOrNull()?.coseValue }.toSet()
    private val authorizationRequestValidator = AuthorizationRequestValidator(
        walletNonceMapStore = walletNonceMapStore,
        allowedDcApiOriginSchemes = allowedDcApiOriginSchemes,
        relyingPartyValidator = relyingPartyValidator,
    )
    private val authenticationResponseFactory = AuthenticationResponseFactory(
        encryptResponse = encryptJarm,
        randomSource = randomSource
    )

    private val presentationFactory = PresentationFactory()

    val metadata: OAuth2AuthorizationServerMetadata by lazy {
        OAuth2AuthorizationServerMetadata(
            issuer = clientId,
            authorizationEndpoint = authorizationEndpoint,
            responseTypesSupported = setOf(VP_TOKEN),
            requestObjectSigningAlgorithmsSupportedStrings = supportedJwsAlgorithms,
            clientIdPrefixesSupported = listOf(
                ClientIdScheme.PreRegistered,
                ClientIdScheme.RedirectUri,
                ClientIdScheme.VerifierAttestation,
                ClientIdScheme.X509SanDns,
                ClientIdScheme.X509Hash
            ).map { it.stringRepresentation }.toSet(),
            responseModesSupported = OpenIdConstants.ResponseMode.entries.map { it.stringRepresentation }.toSet(),
            vpFormatsSupported = VpFormatsSupported(
                vcJwt = SupportedAlgorithmsContainerJwt(
                    algorithmStrings = supportedJwsAlgorithms + holderKeyJwsAlgorithms
                ),
                dcSdJwt = SupportedAlgorithmsContainerSdJwt(
                    sdJwtAlgorithmStrings = supportedJwsAlgorithms,
                    kbJwtAlgorithmStrings = holderKeyJwsAlgorithms,
                ),
                msoMdoc = SupportedAlgorithmsContainerIso(
                    issuerAuthAlgorithmInts = supportedCoseAlgorithms,
                    deviceAuthAlgorithmInts = holderKeyCoseAlgorithms,
                ),
            )
        )
    }

    /**
     * The [metadata] to send when fetching a request object, carrying one ephemeral encryption key valid for exactly
     * that request, if [ephemeralEncryptionKeyService] is set. Must be evaluated exactly once per request.
     */
    private suspend fun metadataForRequestObject(): OAuth2AuthorizationServerMetadata =
        ephemeralEncryptionKeyService?.let {
            metadata.copy(
                jsonWebKeySet = JsonWebKeySet(listOf(it.createKey().toEncryptionJsonWebKey())),
                requestObjectEncryptionAlgValuesSupportedStrings = setOf(JweAlgorithm.ECDH_ES.identifier),
                requestObjectEncryptionEncValuesSupportedStrings = supportedJweEncryptionAlgorithms
                    .map { enc -> enc.identifier }.toSet(),
            )
        } ?: metadata

    private val requestParser = RequestParser(
        ephemeralEncryptionKeyService = ephemeralEncryptionKeyService,
        requireEncryptedRequests = requireEncryptedRequests,
    ) {
        RequestObjectParameters(
            metadata = metadataForRequestObject(),
            nonce = uuid4().toString().also { walletNonceMapStore.put(it, it) })
    }

    /**
     * Parses [input] like [startAuthorizationResponsePreparation], but returns where to fetch a request object passed
     * by reference instead of fetching it, see [OpenId4VpProtocolClient.prepareAuthorizationResponse].
     */
    internal suspend fun parseWithoutFetching(
        input: String,
    ): RequestParser.ParsedRequest = requestParser.parseWithoutFetching(input)

    /** Resolves the request object fetched for [reference] from its [content], see [parseWithoutFetching]. */
    internal suspend fun resolveFetchedRequestObject(
        reference: RequestParser.ParsedRequest.ByReference,
        content: String,
    ): RequestParametersFrom<AuthenticationRequestParameters> =
        requestParser.resolveFetchedRequestObject(reference, content).requireAuthenticationRequest()

    /** Creates an error response for the [error], which can be sent to the verifier / relying party. */
    suspend fun createAuthnErrorResponse(
        error: Throwable,
        state: AuthorizationResponsePreparationState,
    ): KmmResult<AuthenticationResponseResult> = catching {
        Napier.i("createAuthnErrorResponse: ${state.request.parameters.logSummary()}", error)
        val oauth2Error = error.toOAuth2Error(state.request)
        Napier.v { "createAuthnErrorResponse: $oauth2Error" }
        authenticationResponseFactory.createAuthenticationResponse(
            state = state,
            response = AuthenticationResponse.Error(oauth2Error)
        )
    }

    /**
     * Pass in the deserialized [AuthenticationRequestParameters], which were either encoded as query params,
     * or JSON serialized as a JWT Request Object.
     *
     * Exceptions thrown during wrapping the response are caught by [KmmResult],
     * exceptions during request handling result in the [AuthenticationResponseResult] containing the [OAuth2Error].
     */
    suspend fun createAuthnResponse(
        request: RequestParametersFrom<AuthenticationRequestParameters>,
    ): KmmResult<AuthenticationResponseResult> = catching {
        val preparationState = startAuthorizationResponsePreparation(request).getOrThrow()
        finalizeAuthorizationResponseParameters(
            state = preparationState,
            credentialPresentation = null
        ).getOrElse {
            it.getUserSignatureCancellationException()?.let {
                throw it // DON'T create error response for user initiated signature cancellation, just expose it
            }
            return createAuthnErrorResponse(it, preparationState)
        }.let {
            authenticationResponseFactory.createAuthenticationResponse(preparationState, it)
        }
    }

    /**
     * Validates the [AuthenticationRequestParameters] from [params]. The verifier's keys are the `jwks` of its
     * `client_metadata`, else those from [lookupJsonWebKeysForClient]; a `jwks_uri` is ignored, as
     * [OpenID4VP 1.0, 5.1](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-new-parameters)
     * defines only `jwks`, and requires other metadata parameters to be ignored.
     * Clients need to inform the user, get consent, and resume in [finalizeAuthorizationResponse].
     *
     * Exceptions thrown during request parsing are caught by [KmmResult],
     */
    suspend fun startAuthorizationResponsePreparation(
        params: RequestParametersFrom<AuthenticationRequestParameters>,
    ): KmmResult<AuthorizationResponsePreparationState> = catching {
        Napier.i("startAuthorizationResponsePreparation: ${params.parameters.logSummary()}")
        Napier.v { "startAuthorizationResponsePreparation: ${params.parameters}" }
        authorizationRequestValidator.validateAuthorizationRequest(params)
        prepare(params)
    }

    /**
     * Validates [params] under [policy], see [RequestObjectChecks], and prepares the response like the overload
     * without a policy. The preparation state is returned also for a rejected request, e.g. to show the user why,
     * or to answer the verifier with an error from [finalizeAuthorizationResponse]: check the decision of
     * [AuthorizationRequestValidation.validationReport] before presenting anything.
     *
     * Fails only if the request can not be prepared at all, e.g. if its presentation request can not be loaded.
     */
    suspend fun startAuthorizationResponsePreparation(
        params: RequestParametersFrom<AuthenticationRequestParameters>,
        policy: ValidationPolicy,
    ): KmmResult<AuthorizationRequestValidation> = catching {
        val validation = authorizationRequestValidator.validate(params, policy)
        Napier.i(
            "startAuthorizationResponsePreparation: ${params.parameters.logSummary()}, " +
                    "decision=${validation.report.decision}"
        )
        Napier.v(validation.report.firstRejection()) {
            "startAuthorizationResponsePreparation: ${params.parameters}, report=${validation.report}"
        }
        AuthorizationRequestValidation(
            validationReport = validation.report,
            preparationState = prepare(params),
            relyingParty = validation.relyingParty,
        )
    }

    private fun prepare(
        params: RequestParametersFrom<AuthenticationRequestParameters>,
    ): AuthorizationResponsePreparationState {
        val loadedKeys = (params.parameters.clientMetadata?.jsonWebKeySet?.keys
            ?: lookupJsonWebKeysForClient(JsonWebKeyLookupInput(params.parameters.clientId))?.keys)
        val jsonWebKeys = loadedKeys?.combine(params.extractLeafCertKey())
        return AuthorizationResponsePreparationState(
            request = params,
            credentialPresentationRequest = params.parameters.loadCredentialRequest(),
            clientMetadata = params.parameters.clientMetadata,
            jsonWebKeys = jsonWebKeys,
            verifierInfo = params.parameters.verifierInfo,
            audience = params.extractAudience(jsonWebKeys)
        )
    }

    /**
     * Finalize the authorization response, given the [preparationState] from [startAuthorizationResponsePreparation],
     * and the [credentialPresentation] selected by the user. Without it, this presents the default submission of
     * [getMatchingCredentials], i.e. of all stored credentials, also for a request through the Digital Credentials
     * API: use [DcApiHolder.finalizeAuthorizationResponse] to present only the credentials the platform selected.
     */
    suspend fun finalizeAuthorizationResponse(
        preparationState: AuthorizationResponsePreparationState,
        credentialPresentation: CredentialPresentation? = null,
    ): KmmResult<AuthenticationResponseResult> = catching {
        finalizeAuthorizationResponseParameters(
            state = preparationState,
            credentialPresentation = credentialPresentation
        ).getOrElse {
            it.getUserSignatureCancellationException()?.let { userCancellationException ->
                throw userCancellationException // DON'T create error response for user initiated signature cancellation
            }
            return createAuthnErrorResponse(it, preparationState)
        }.let {
            authenticationResponseFactory.createAuthenticationResponse(preparationState, it)
        }
    }

    /**
     * Finalize the authorization response parameters
     *
     * @param state from [startAuthorizationResponsePreparation]
     * @param credentialPresentation the credentials that are actually being used for the VP
     */
    private suspend fun finalizeAuthorizationResponseParameters(
        state: AuthorizationResponsePreparationState,
        credentialPresentation: CredentialPresentation?,
    ): KmmResult<AuthenticationResponse> = catching {
        Napier.i(
            "finalizeAuthorizationResponse: ${state.request.parameters.logSummary()}, " +
                    "selected=${credentialPresentation != null}"
        )
        Napier.v { "finalizeAuthorizationResponse: $credentialPresentation" }
        with(state) {
            val presentation = credentialPresentation
                ?: getMatchingCredentials(state).getOrThrow().toDefaultCredentialPresentation().getOrElse {
                    throw AccessDenied("No stored credentials satisfy the request", it)
                }
            val resultContainer = presentationFactory.createPresentation(
                state = state,
                holder = holder,
                credentialPresentation = presentation
            ).getOrThrow()
            val parameters = AuthenticationResponseParameters(
                state = request.parameters.state,
                vpToken = when (resultContainer) {
                    is DCQLParameters -> resultContainer.vpToken
                    is DeviceRetrievalParameters ->
                        throw InvalidRequest("ISO Device Retrieval responses are not OpenID4VP presentations")
                },
            )
            AuthenticationResponse.Success(parameters)
        }
    }

    private fun RequestParametersFrom<AuthenticationRequestParameters>.extractLeafCertKey(): JsonWebKey? =
        ((this as? RequestParametersFrom.Jws<AuthenticationRequestParameters>)?.jws as? JwsCompact.Raw)
            ?.let { catchingUnwrapped { it.decodeProtectedHeader<JwsHeaderOpenId4VpRequest>() }.getOrNull() }
            ?.let { catchingUnwrapped { it.parseCertificateChain() }.getOrNull() }
            ?.firstOrNull()?.publicKey?.jsonWebKey

    /**
     * Matches the presentation request from [preparationState] against the holder's available credentials.
     *
     * This only returns candidates for wallet UI and consent; it neither selects a submission nor creates or signs a
     * response. Turn the chosen candidates into a [CredentialPresentation] and pass it to
     * [finalizeAuthorizationResponse]. The returned subtype mirrors the request language so its selection rules stay
     * available to the caller.
     *
     * This matches all stored credentials, also for a request through the Digital Credentials API: use
     * [DcApiHolder.getMatchingCredentials] to match only the credentials the platform selected (`credentialIds`).
     *
     * Returns only credentials whose algorithms the verifier accepts by the `vp_formats_supported` of its client
     * metadata (OpenID4VP 1.0, Appendix B): the issuer's, and the one of the holder key the credential is bound to, as
     * [Holder.holderKeyResolver] resolves it.
     */
    suspend fun getMatchingCredentials(
        preparationState: AuthorizationResponsePreparationState,
    ): KmmResult<HolderCredentialMatchingResult<SubjectCredentialStore.StoreEntry>> = catching {
        val presentationRequest = preparationState.credentialPresentationRequest
            ?: throw InvalidRequest("No credential presentation request is available")
        holder.matchPresentationRequestAgainstCredentialStore(presentationRequest).getOrThrow()
            .filterByAlgorithms(preparationState.clientMetadata?.vpFormatsSupported)
    }

    /** This result for the credentials whose algorithms [formats] accept only, or all of them without [formats]. */
    private suspend fun HolderCredentialMatchingResult<SubjectCredentialStore.StoreEntry>.filterByAlgorithms(
        formats: VpFormatsSupported?,
    ): HolderCredentialMatchingResult<SubjectCredentialStore.StoreEntry> =
        if (formats == null) this
        else {
            // Checking the algorithms suspends, the filter does not
            val accepted = matchingResult.credentials.filter { credential ->
                formats.acceptsAlgorithmsOf(credential, holder.holderKeyResolver, requiresProofOfPossession(credential))
            }
            filterCredentials { credential -> accepted.any { it === credential } }
        }

    /**
     * Whether [credential] is presented with a proof of possession of its holder key: unless a DCQL credential query
     * it matches sets `require_cryptographic_holder_binding` to `false` (OpenID4VP 1.0, 6.1).
     */
    private fun HolderCredentialMatchingResult<SubjectCredentialStore.StoreEntry>.requiresProofOfPossession(
        credential: SubjectCredentialStore.StoreEntry,
    ): Boolean = when (this) {
        is DCQLMatchingResult -> matchingResult.dcqlQuery.credentials
            .filter { query ->
                matchingResult.credentialQueryMatches[query.id].orEmpty().any { it.credential === credential }
            }
            .all { it.requireCryptographicHolderBinding }

        is IsoDeviceRetrievalMatchingResult -> true
    }

    /**
     * DC API:
     * The audience for the response (for example, the `aud` value in a Key Binding JWT) MUST be the
     * Origin, prefixed with `origin:`, for example `origin:https://verifier.example.com/`.
     * This is the case even for signed requests. Therefore, when using OpenID4VP over the DC API,
     * the Client Identifier is not used as the audience for the response.
     */
    @Throws(OAuth2Exception::class)
    private fun RequestParametersFrom<AuthenticationRequestParameters>.extractAudience(
        clientJsonWebKeySet: Collection<JsonWebKey>?,
    ) = when (this) {
        is RequestParametersFrom.DcApiRequest -> "origin:$callingOrigin"
        else -> parameters.clientId
            ?: parameters.issuer
            ?: clientJsonWebKeySet?.firstOrNull()
                ?.let { it.keyId ?: it.didEncoded ?: it.jwkThumbprint }
            ?: throw InvalidRequest("could not parse audience")
    }

    private fun AuthenticationRequestParameters.loadCredentialRequest(): CredentialPresentationRequest? =
        if (responseType?.contains(VP_TOKEN) == true) {
            dcqlQuery?.let { CredentialPresentationRequest.DCQLRequest(it) }
        } else null

}

/**
 * The type argument of [RequestParametersFrom] is erased, so casting it can never fail on its own: guard the cast with
 * the runtime type of the parameters, so that a request we can not process in OpenID4VP, e.g. an RQES signature
 * request, or a JAR request that has not been resolved into an authorization request, is reported as an OAuth 2.0
 * error instead of failing with a [ClassCastException] somewhere inside request validation.
 */
@Suppress("UNCHECKED_CAST")
internal fun RequestParametersFrom<*>.requireAuthenticationRequest(): RequestParametersFrom<AuthenticationRequestParameters> =
    if (parameters is AuthenticationRequestParameters)
        this as RequestParametersFrom<AuthenticationRequestParameters>
    else throw InvalidRequest("not an authorization request: ${parameters::class.simpleName}")

private fun Collection<JsonWebKey>?.combine(certKey: JsonWebKey?): Collection<JsonWebKey> =
    certKey?.let { (this ?: listOf()) + certKey } ?: this ?: listOf()

fun Throwable.toOAuth2Error(
    request: RequestParametersFrom<*>,
): OAuth2Error = toOAuth2Error(state = request.parameters.state())

private fun RequestParameters.state() = when (this) {
    is AuthenticationRequestParameters -> this.state
    is JarRequestParameters -> this.state
    is RequestObjectParameters -> null
    is SignatureRequestParameters -> this.state
    is RequestParametersFrom.IsoMdocDcApi.IsoMdocRequestWrapper -> null
}

fun Throwable.toOAuth2Error(
    state: String?,
): OAuth2Error = when (this) {
    is OAuth2Exception -> this.toOAuth2Error().copy(state = state)
    else -> OAuth2Error(
        error = INVALID_REQUEST,
        errorDescription = message,
        state = state
    )
}

/** Identifies the request without logging all of it, e.g. its signed request object and the verifier's metadata. */
private fun AuthenticationRequestParameters.logSummary() =
    "client_id=${clientId}, response_mode=${responseMode?.stringRepresentation}, " +
            "response_uri=${responseUrl}, redirect_uri=${redirectUrl}"
