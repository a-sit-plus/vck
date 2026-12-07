package at.asitplus.wallet.lib.openid

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.dcapi.DCAPIResponse
import at.asitplus.dcapi.DigitalCredentialInterface
import at.asitplus.dcapi.IsoMdocResponse
import at.asitplus.iso.sha256
import at.asitplus.openid.RequestParametersFrom.*
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.wallet.lib.agent.CredentialMatchingResult
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.Holder
import at.asitplus.wallet.lib.agent.HolderAgent
import at.asitplus.wallet.lib.agent.HolderKeyResolver
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.SubjectCredentialStore
import at.asitplus.wallet.lib.agent.filterCredentials
import at.asitplus.wallet.lib.agent.toDefaultCredentialPresentation
import at.asitplus.wallet.lib.data.CredentialPresentation
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.oidvci.OAuth2Exception.AccessDenied
import at.asitplus.wallet.lib.validation.RelyingPartyValidationResult
import at.asitplus.wallet.lib.validation.RelyingPartyValidator
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.ValidationReport
import io.github.aakira.napier.Napier
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.serialization.encodeToByteArray
import kotlin.jvm.JvmOverloads

/**
 * Handles requests received through the W3C Digital Credentials API, similar to [DcApiVerifier] on the relying
 * party side.
 *
 * The browser API may transport OpenID4VP or ISO/IEC 18013-7 Annex C requests. This class provides one wallet-facing
 * entry point and delegates the protocol-specific work to [OpenId4VpHolder] or [Iso180137AnnexCHolder].
 */
class DcApiHolder @JvmOverloads constructor(
    private val holder: Holder = HolderAgent(
        holderKeyResolver = HolderKeyResolver.single(EphemeralKeyWithoutCert.createBlocking()),
    ),
    private val openId4VpHolder: OpenId4VpHolder = OpenId4VpHolder(holder = holder),
    private val iso180137AnnexCHolder: Iso180137AnnexCHolder = Iso180137AnnexCHolder(holder = holder),
    /**
     * Validates the relying party behind ISO/IEC 18013-7 Annex C requests, see [RelyingPartyValidator]; configure
     * the one for OpenID4VP requests on [openId4VpHolder].
     */
    private val relyingPartyValidator: RelyingPartyValidator = RelyingPartyValidator(),
) {

    @Deprecated(
        "keyMaterial only creates the default holder: pass the holder instead",
        ReplaceWith(
            "DcApiHolder(holder = holder, openId4VpHolder = openId4VpHolder, " +
                "iso180137AnnexCHolder = iso180137AnnexCHolder, relyingPartyValidator = relyingPartyValidator)"
        )
    )
    @JvmOverloads
    constructor(
        keyMaterial: KeyMaterial,
        // Deprecated itself, this constructor keeps creating its default holder from keyMaterial.
        @Suppress("DEPRECATION") holder: Holder = HolderAgent(keyMaterial),
        openId4VpHolder: OpenId4VpHolder = OpenId4VpHolder(holder = holder),
        iso180137AnnexCHolder: Iso180137AnnexCHolder = Iso180137AnnexCHolder(holder = holder),
        relyingPartyValidator: RelyingPartyValidator = RelyingPartyValidator(),
    ) : this(holder, openId4VpHolder, iso180137AnnexCHolder, relyingPartyValidator)

    /**
     * Validates the request and prepares credential selection. Clients can inspect the returned state, ask for user
     * consent, and resume with [finalizeAuthorizationResponse].
     */
    suspend fun startAuthorizationResponsePreparation(
        request: DcApiRequest,
    ): KmmResult<DcApiPreparationState> = catching {
        Napier.i(
            "startAuthorizationResponsePreparation: protocol=${request.protocol.protocol}, " +
                    "calling_origin=${request.callingOrigin}"
        )
        Napier.v { "startAuthorizationResponsePreparation: $request" }
        when (request) {
            is OpenId4VpDcApiSigned -> DcApiPreparationState.OpenId4Vp(
                openId4VpHolder.startAuthorizationResponsePreparation(request).getOrThrow()
            )

            is OpenId4VpDcApiMultiSigned -> DcApiPreparationState.OpenId4Vp(
                openId4VpHolder.startAuthorizationResponsePreparation(request).getOrThrow()
            )

            is OpenId4VpDcApiUnsigned -> DcApiPreparationState.OpenId4Vp(
                openId4VpHolder.startAuthorizationResponsePreparation(request).getOrThrow()
            )

            is IsoMdocDcApi -> DcApiPreparationState.Iso180137AnnexC(
                request = request,
                presentationRequest = iso180137AnnexCHolder.createPresentationRequest(request).getOrThrow(),
            )
        }
    }

    /**
     * Validates [request] under [policy] and prepares credential selection like the overload without a policy, also
     * for a rejected request: check the decision of [DcApiRequestValidation.validationReport] before presenting.
     * For an ISO/IEC 18013-7 Annex C request, which has no request object, the report is the one of its relying
     * party, reported like a proximity request, see [RelyingPartyValidator.validate]: a request without reader
     * authentication is rejected as unsigned, and one without registration certificates as
     * [ValidationPolicy.registration] says.
     */
    suspend fun startAuthorizationResponsePreparation(
        request: DcApiRequest,
        policy: ValidationPolicy,
    ): KmmResult<DcApiRequestValidation> = catching {
        Napier.i(
            "startAuthorizationResponsePreparation: protocol=${request.protocol.protocol}, " +
                    "calling_origin=${request.callingOrigin}"
        )
        Napier.v { "startAuthorizationResponsePreparation: $request" }
        when (request) {
            is OpenId4VpDcApiSigned -> openId4VpHolder.startAuthorizationResponsePreparation(request, policy)
                .getOrThrow().toDcApi()

            is OpenId4VpDcApiMultiSigned -> openId4VpHolder.startAuthorizationResponsePreparation(request, policy)
                .getOrThrow().toDcApi()

            is OpenId4VpDcApiUnsigned -> openId4VpHolder.startAuthorizationResponsePreparation(request, policy)
                .getOrThrow().toDcApi()

            is IsoMdocDcApi -> {
                val relyingParty = request.validateRelyingParty(relyingPartyValidator, policy)
                DcApiRequestValidation(
                    validationReport = relyingParty.report,
                    preparationState = DcApiPreparationState.Iso180137AnnexC(
                        request = request,
                        presentationRequest = iso180137AnnexCHolder.createPresentationRequest(request).getOrThrow(),
                    ),
                    relyingParty = relyingParty,
                )
            }
        }
    }

    private fun AuthorizationRequestValidation.toDcApi() =
        DcApiRequestValidation(validationReport, DcApiPreparationState.OpenId4Vp(preparationState), relyingParty)

    /** Matches wallet credentials using the protocol and platform-selected credential IDs recorded in [state]. */
    suspend fun getMatchingCredentials(
        state: DcApiPreparationState,
    ): KmmResult<CredentialMatchingResult<SubjectCredentialStore.StoreEntry>> =
        when (state) {
            is DcApiPreparationState.OpenId4Vp -> openId4VpHolder.getMatchingCredentials(state.state)
            is DcApiPreparationState.Iso180137AnnexC -> iso180137AnnexCHolder.getMatchingCredentials(state.request)
        }.mapCatching { it.filterBySelectedIdentifiers(state.request.credentialIds) }

    /**
     * This result for the credentials the platform selected only, i.e. those whose [calcDcApiId] is in
     * [credentialIds]; without [credentialIds], for all of them. A credential without an identifier, e.g. a VC-JWT,
     * which is not registered with the platform, is not selected.
     */
    private suspend fun CredentialMatchingResult<SubjectCredentialStore.StoreEntry>.filterBySelectedIdentifiers(
        credentialIds: Collection<String>?,
    ): CredentialMatchingResult<SubjectCredentialStore.StoreEntry> =
        if (credentialIds == null) this
        else {
            // Computing the identifiers suspends, the filter does not
            val selected = matchingResult.credentials.filter { credential ->
                catchingUnwrapped { credential.calcDcApiId() in credentialIds }.getOrDefault(false)
            }
            filterCredentials { credential -> selected.any { it === credential } }
        }

    /**
     * Creates a protocol-agnostic response to return through the browser's Digital Credentials API.
     *
     * Encode the result with `toAndroidDcApiResponseJson()` on Android or, for an Annex C request,
     * `toIosIsoMdocResponseBytes()` on iOS. Annex C requires a
     * [CredentialPresentation.IsoDeviceRetrievalPresentation]; OpenID4VP uses the presentation type requested by
     * its [CredentialPresentationRequest].
     *
     * Without [credentialPresentation], presents the default submission of the credentials the platform selected, see
     * [getMatchingCredentials]. An OpenID4VP request they can not satisfy is answered with `access_denied`
     * (OpenID4VP 1.0, 8.5).
     */
    suspend fun finalizeAuthorizationResponse(
        state: DcApiPreparationState,
        credentialPresentation: CredentialPresentation? = null,
    ): KmmResult<DigitalCredentialInterface> = catching {
        Napier.i(
            "finalizeAuthorizationResponse: protocol=${state.request.protocol.protocol}, " +
                    "selected=${credentialPresentation != null}"
        )
        Napier.v { "finalizeAuthorizationResponse: $credentialPresentation" }
        when (state) {
            is DcApiPreparationState.OpenId4Vp -> {
                val presentation = credentialPresentation ?: defaultPresentation(state).getOrElse {
                    return@catching openId4VpHolder.createAuthnErrorResponse(it, state.state).getOrThrow()
                        .toDigitalCredential()
                }
                openId4VpHolder.finalizeAuthorizationResponse(
                    preparationState = state.state,
                    credentialPresentation = presentation,
                ).getOrThrow().toDigitalCredential()
            }

            is DcApiPreparationState.Iso180137AnnexC -> {
                val presentation = credentialPresentation ?: defaultPresentation(state).getOrThrow()
                require(presentation is CredentialPresentation.IsoDeviceRetrievalPresentation) {
                    "ISO 18013-7 Annex C requires an ISO Device Retrieval presentation"
                }
                IsoMdocResponse(
                    DCAPIResponse(
                        iso180137AnnexCHolder.finalizeResponse(
                            request = state.request,
                            credentialPresentation = presentation,
                        ).getOrThrow()
                    )
                )
            }
        }
    }

    /**
     * The default submission of the credentials the platform selected, see [getMatchingCredentials]. Fails with
     * [AccessDenied] if they do not satisfy the request (OpenID4VP 1.0, 8.5: "The Wallet did not have the requested
     * Credentials to satisfy the Authorization Request").
     */
    private suspend fun defaultPresentation(state: DcApiPreparationState): KmmResult<CredentialPresentation> =
        catching {
            getMatchingCredentials(state).getOrThrow().toDefaultCredentialPresentation().getOrElse {
                throw AccessDenied("No selected credential satisfies the request", it)
            }
        }

    private fun AuthenticationResponseResult.toDigitalCredential(): DigitalCredentialInterface {
        require(this is AuthenticationResponseResult.DcApi) { "Expected OpenID4VP DC API response" }
        require(params is DigitalCredentialInterface) { "OpenID4VP DC API response is not a DigitalCredentialInterface" }
        return params
    }
}

/**
 * Opaque continuation state for a two-step [DcApiHolder] flow.
 *
 * [presentationRequest] is suitable for UI rendering and credential selection. Pass the same state back to
 * [DcApiHolder.getMatchingCredentials] and [DcApiHolder.finalizeAuthorizationResponse].
 */
sealed class DcApiPreparationState {
    abstract val request: DcApiRequest
    abstract val presentationRequest: CredentialPresentationRequest?

    data class OpenId4Vp(
        val state: AuthorizationResponsePreparationState,
    ) : DcApiPreparationState() {
        override val request: DcApiRequest
            get() = state.request as DcApiRequest
        override val presentationRequest: CredentialPresentationRequest?
            get() = state.credentialPresentationRequest
    }

    data class Iso180137AnnexC(
        override val request: IsoMdocDcApi,
        override val presentationRequest: CredentialPresentationRequest.IsoDeviceRetrieval,
    ) : DcApiPreparationState()
}

/**
 * The [validationReport] of a request through the Digital Credentials API, and the [preparationState] to answer it
 * with, also if the request is rejected, see [DcApiHolder.startAuthorizationResponsePreparation].
 */
data class DcApiRequestValidation(
    val validationReport: ValidationReport,
    val preparationState: DcApiPreparationState,
    /**
     * The result of validating the relying party of an OpenID4VP request carrying registration certificates
     * (WRPRCs), or of any Annex C request, with the relying party if accepted, and what its WRPRCs say in any case,
     * see
     * [RelyingPartyValidationResult.untrustedRegistrations]. Its report is the
     * [at.asitplus.wallet.lib.validation.RelyingPartyChecks] child of [validationReport] for an OpenID4VP request,
     * and [validationReport] itself for an Annex C request. `null` for an OpenID4VP request without WRPRCs.
     */
    val relyingParty: RelyingPartyValidationResult? = null,
) {
    init {
        require(
            relyingParty == null || relyingParty.report == validationReport ||
                    relyingParty.report in validationReport.children
        ) { "The report of the relying party is the report of the request, or a child of it" }
    }
}


/**
 * A stable identifier for registering the credential in the System's DC API picker,
 * which will get passed back to us in [DcApiRequest.credentialIds] for the credentials the End-User selected there,
 * to which [DcApiHolder.getMatchingCredentials] restricts the matches. It is the `jti` of a VC-JWT or an SD-JWT,
 * or else the hex-encoded SHA-256 hash of the serialized SD-JWT, or of the `IssuerSigned` structure of an mdoc, so it
 * stays the same as long as the credential is stored.
 *
 * @throws IllegalArgumentException if the credential can not be serialized
 */
@Throws(IllegalArgumentException::class, CancellationException::class)
suspend fun SubjectCredentialStore.StoreEntry.calcDcApiId(): String = when (this) {
    is SubjectCredentialStore.StoreEntry.Vc -> vc.jwtId
    is SubjectCredentialStore.StoreEntry.SdJwt -> sdJwt.jwtId
        ?: joseCompliantSerializer.encodeToString(sdJwt).encodeToByteArray().sha256().toHexString()

    is SubjectCredentialStore.StoreEntry.Iso -> coseCompliantSerializer.encodeToByteArray(issuerSigned).sha256()
        .toHexString()
}
