package at.asitplus.wallet.lib.validation

import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.etsi.relyingParty.WrpPayload
import at.asitplus.iso.DeviceRequest
import at.asitplus.iso.SessionTranscript
import at.asitplus.openid.AuthenticationRequestParameters
import at.asitplus.openid.OpenIdConstants.ClientIdScheme
import at.asitplus.openid.RequestParametersFrom
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsGeneral
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.typed
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.wallet.lib.agent.validation.TimeScope
import at.asitplus.wallet.lib.agent.validation.relyingParty.AuthenticatedReader
import at.asitplus.wallet.lib.agent.validation.relyingParty.InvalidRegistrationCertificateException
import at.asitplus.wallet.lib.agent.validation.relyingParty.MissingRegistrationCertificateException
import at.asitplus.wallet.lib.agent.validation.relyingParty.ReaderAuthenticationVerifier
import at.asitplus.wallet.lib.agent.validation.relyingParty.UnsupportedWrpRequestException
import at.asitplus.wallet.lib.agent.validation.relyingParty.WrpRegistrationCertificate
import at.asitplus.wallet.lib.agent.validation.relyingParty.accessCertificate.WrpacIdentifier
import at.asitplus.wallet.lib.agent.validation.relyingParty.registrationCertificate.WrpCredentialRequest
import at.asitplus.wallet.lib.cbor.CoseHeaderWrprc
import at.asitplus.wallet.lib.jws.JwsHeaderOpenId4VpRequest
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.decodeProtectedHeader
import at.asitplus.wallet.lib.jws.parseCertificateChain
import at.asitplus.wallet.lib.validation.CheckOutcome.*
import kotlinx.serialization.decodeFromByteArray
import kotlin.jvm.JvmOverloads
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant
import kotlinx.serialization.json.JsonElement

/**
 * Validates the wallet-relying party behind a request, as a wallet: its access certificate (WRPAC), which has
 * signed the request, and every registration certificate (WRPRC) in it, with the credentials it requests.
 *
 * Replaces `WrpAuthenticationRequestValidator`, `WrpacValidator`, and `WrprcValidator` with one report.
 */
class RelyingPartyValidator @JvmOverloads constructor(
    /** The sources of trust in relying parties. A source that is not configured blocks trust for what it covers. */
    private val trust: RelyingPartyTrustAnchors = RelyingPartyTrustAnchors(),
    /** Resolves and validates the status of WRPRCs. Without a resolver, their status is blocked. */
    private val statusValidator: StatusValidator = StatusValidator(),
    private val signatureCheck: SignatureCheck = SignatureCheck(),
    /** A WRPRC expires not later than 12 months after its issuance (ETSI TS 119 475 V1.2.1, GEN-5.2.4-08). */
    private val maxRegistrationValidity: Duration = 365.days,
    private val clock: Clock = Clock.System,
) {

    /**
     * Validates the relying party of the signed OpenID4VP [request] under [policy]: the request is signed with the
     * WRPAC in its `x5c`, and carries one WRPRC in `verifier_info` for its DCQL query. The clock is read once, all
     * checks use that time.
     *
     * An ISO mdoc request over the Digital Credentials API needs its session transcript, see the overload [validate].
     */
    suspend fun validate(
        request: RequestParametersFrom<*>,
        policy: ValidationPolicy,
    ): RelyingPartyValidationResult = when (request) {
        is RequestParametersFrom.Jws<*> -> extractSigned(
            jws = (request.jws as? JwsCompact.Raw)?.let { raw ->
                catchingUnwrapped { raw.typed<JwsHeaderOpenId4VpRequest, JsonElement>() }.getOrNull()
            },
            parameters = request.parameters as? AuthenticationRequestParameters,
        )

        is RequestParametersFrom.OpenId4VpDcApiSigned -> extractSigned(
            jws = request.jwsTyped,
            parameters = request.parameters
        )

        is RequestParametersFrom.IsoMdocDcApi ->
            unsupported("The session transcript is required for ISO mdoc reader authentication")

        else -> unsigned("The request is not signed by a wallet-relying party")
    }.let { validate(it, policy) }

    /**
     * Validates the relying party of the ISO mdoc [request] under [policy], like the overload for its device
     * request. The clock is read once, all checks use that time.
     */
    suspend fun validate(
        request: RequestParametersFrom.IsoMdocDcApi,
        sessionTranscript: SessionTranscript,
        policy: ValidationPolicy,
    ): RelyingPartyValidationResult =
        validate(request.parameters.isoMdocRequest.deviceRequest, sessionTranscript, policy)

    /**
     * Validates the relying party of the ISO mdoc [deviceRequest] under [policy], e.g. of a proximity presentation
     * over BLE or NFC: every document request is authenticated by one WRPAC over [sessionTranscript] (ISO/IEC
     * 18013-5:2021, 9.1.4), see [ReaderAuthenticationVerifier.authenticate], and carries the WRPRC for it in
     * `euWrprc`, as far as [ValidationPolicy.registration] requires one. The clock is read once, all checks use that
     * time.
     *
     * Reader authentication is optional (9.1.4): a request without any is reported as unsigned, like an unsigned
     * authorization request, with the `signature` of the WRPAC not applicable and `requestData` failing with an
     * [UnsupportedWrpRequestException], so that a wallet can tell an unauthenticated reader from one whose reader
     * authentication does not verify, whose `signature` fails. A request that authenticates only some of its document
     * requests (ISO/IEC FDIS 18013-5:2026, 11.5.4) fails `requestData` alike, as the others are not bound to the
     * reader, while its `signature` passes; so does a request with a `deviceRequestInfo`, e.g. use cases, but without
     * a `readerAuthAll`, the only signature that covers it (ISO/IEC FDIS 18013-5:2026, 11.5.4).
     *
     * A reader may sign the request with several `readerAuthAll` signatures, e.g. one for each trust framework it
     * takes part in: the report is about the first chain whose WRPAC is accepted and links to every WRPRC, else the
     * first one whose WRPAC is accepted, else the first one.
     */
    suspend fun validate(
        deviceRequest: DeviceRequest,
        sessionTranscript: SessionTranscript,
        policy: ValidationPolicy,
    ): RelyingPartyValidationResult = validate(extractMdoc(deviceRequest, sessionTranscript), policy)

    /**
     * Whether trust in the client identifier of a request can be decided for any client identifier prefix, see
     * [clientTrust].
     */
    val hasClientIdentifierTrust: Boolean
        get() = trust.coversClientIdentifiers

    /**
     * Whether the relying party of [request] is trusted for its client identifier prefix at [at], tolerating
     * [timeLeeway] for the validity of certificates, as a wallet must
     * establish before answering (OpenID4VP 1.0, 5.9.3), from the source in [RelyingPartyTrustAnchors] that covers
     * the prefix. Only trust, the signature of the request and the binding of the client identifier are validated
     * by the caller, e.g. with the [ClientTrust.keys].
     */
    suspend fun clientTrust(
        request: RequestParametersFrom<AuthenticationRequestParameters>,
        at: Instant,
        timeLeeway: Duration = Duration.ZERO,
    ): ClientTrust {
        val timeScope = TimeScope(at, timeLeeway)
        val signed = request as? RequestParametersFrom.RequestParametersSigned<AuthenticationRequestParameters>
        return when (val prefix = request.parameters.clientIdSchemeExtracted) {
            ClientIdScheme.X509SanDns, ClientIdScheme.X509Hash -> ClientTrust(
                TrustValidation(
                    outcome = checkTrust(
                        chain = signed?.firstHeader()
                            ?.let { catchingUnwrapped { it.parseCertificateChain() }.getOrNull() },
                        anchors = trust.accessCertificates?.invoke(),
                        at = timeScope,
                        rule = TrustRule.CHAIN_TO_ANCHOR,
                    ),
                    source = ACCESS_CERTIFICATE_PROVIDERS,
                )
            )

            is ClientIdScheme.VerifierAttestation -> ClientTrust(verifierAttesterTrust(signed, timeScope))
            // The wallet authenticates an unsigned DC API client through the platform-provided calling origin, and any
            // client_id it carries is ignored (OpenID4VP 1.0, A.3.1)
            is ClientIdScheme.PreRegistered if request is RequestParametersFrom.OpenId4VpDcApiUnsigned ->
                ClientTrust(TrustValidation(NotApplicable))

            is ClientIdScheme.PreRegistered -> preRegisteredTrust(request.parameters.clientIdWithoutPrefix)
            // There is no method to obtain a trusted key for this prefix (OpenID4VP 1.0, 5.9.3), and no request
            // without client_id, i.e. an unsigned DC API request, can be trusted beyond its calling origin
            is ClientIdScheme.RedirectUri, null -> ClientTrust(
                TrustValidation(
                    if (signed == null) NotApplicable
                    else Blocked(IllegalArgumentException("The client identifier prefix establishes no trusted key"))
                )
            )

            else -> customTrust(request, prefix)
        }
    }

    /**
     * The verifier attestation in the `jwt` header has to be issued by a party the wallet trusts: one of
     * [VerifierAttesters.certificates] issued its signing certificate, or one of [VerifierAttesters.keys] signed it
     * (OpenID4VP 1.0, 12). Its signature with its own key and its claims are validated by the caller.
     */
    private suspend fun verifierAttesterTrust(
        signed: RequestParametersFrom.RequestParametersSigned<AuthenticationRequestParameters>?,
        at: TimeScope,
    ): TrustValidation {
        val verifierAttestation = (signed?.jws as? JwsCompact.Raw)
            ?.let { catchingUnwrapped { it.decodeProtectedHeader<JwsHeaderOpenId4VpRequest>() }.getOrNull() }
            ?.verifierAttestation
            ?: return TrustValidation(Blocked(IllegalArgumentException("The request has no verifier attestation")))
        val attesters = trust.verifierAttesters
            ?: return TrustValidation(Blocked(IllegalStateException("No verifier attesters configured")))
        val attestation = catchingUnwrapped { verifierAttestation.typed<JwsHeaderRfc7515, JsonElement>() }
            .getOrElse { return TrustValidation(Failed(it), source = VERIFIER_ATTESTERS) }
        val chain = catchingUnwrapped { attestation.header.parseCertificateChain() }
            .getOrElse { return TrustValidation(Failed(it), source = VERIFIER_ATTESTERS) }
        val outcome = if (chain != null) {
            checkTrust(chain, attesters.certificates?.invoke(), at, TrustRule.ISSUED_BY_ANCHOR_OR_LISTED)
        } else {
            val keys = attesters.keys?.invoke()
                ?: return TrustValidation(Blocked(IllegalStateException("No keys of verifier attesters configured")))
            if (keys.any { signatureCheck.verify(attestation, it).outcome == Passed }) Passed
            else Failed(IllegalArgumentException("The verifier attestation is not signed by a trusted attester"))
        }
        return TrustValidation(outcome, source = VERIFIER_ATTESTERS)
    }

    /** The client identifier has to be known in advance, with the keys requests of it are signed with. */
    private suspend fun preRegisteredTrust(clientId: String?): ClientTrust {
        val clients = trust.preRegisteredClients
            ?: return ClientTrust(
                TrustValidation(Blocked(IllegalStateException("No pre-registered clients configured")))
            )
        val keys = clientId?.let { clients.keys(it) }?.takeIf { it.isNotEmpty() }
            ?: return ClientTrust(
                TrustValidation(
                    Failed(IllegalArgumentException("client_id $clientId is not a pre-registered relying party")),
                    source = PRE_REGISTERED_CLIENTS,
                )
            )
        return ClientTrust(TrustValidation(Passed, source = PRE_REGISTERED_CLIENTS), keys)
    }

    private suspend fun customTrust(
        request: RequestParametersFrom<AuthenticationRequestParameters>,
        prefix: ClientIdScheme,
    ): ClientTrust {
        val custom = trust.clientIdentifierPrefixes
            ?: return ClientTrust(
                TrustValidation(
                    Blocked(IllegalStateException("No trust source for the client identifier prefix of $prefix"))
                )
            )
        return catching { custom.keys(request) }.fold(
            onSuccess = { ClientTrust(TrustValidation(Passed, source = CLIENT_IDENTIFIER_PREFIXES), it) },
            onFailure = { ClientTrust(TrustValidation(Failed(it), source = CLIENT_IDENTIFIER_PREFIXES)) },
        )
    }

    private fun RequestParametersFrom.RequestParametersSigned<AuthenticationRequestParameters>.firstHeader():
            JwsHeader? = catchingUnwrapped {
        when (val jws = jws) {
            is JwsCompact.Raw -> jws.typed<JwsHeaderOpenId4VpRequest, JsonElement>().header
            is JwsGeneral.Raw -> jws.typed<JwsHeaderOpenId4VpRequest, JsonElement>().headers.firstOrNull()
            else -> null
        }
    }.getOrNull()

    private suspend fun validate(
        request: ExtractedRequest,
        policy: ValidationPolicy,
    ): RelyingPartyValidationResult {
        val timeScope = TimeScope(clock.now(), policy.timeLeeway)
        val registration = request.registration.takeUnless {
            policy.registration == RegistrationPolicy.ValidateIfPresent &&
                    it.cause() is MissingRegistrationCertificateException
        } ?: NotApplicable
        val access = selectAccessCertificate(
            request = request,
            requireIdentifier = request.registrationCertificates.isNotEmpty() ||
                    policy.registration == RegistrationPolicy.Require,
            policy = policy,
            now = timeScope.now,
        )
        val registrations = request.registrationCertificates.map { (certificate, requests) ->
            val evaluation = evaluateRegistrationCertificate(
                certificate = certificate,
                accessIdentifier = access.evaluation.identifier,
                purpose = RegistrationPurpose.Presentation(requests),
                anchors = trust.registrationCertificates,
                source = REGISTRATION_CERTIFICATE_PROVIDERS,
                signatureCheck = signatureCheck,
                maxValidity = maxRegistrationValidity,
                timeScope = timeScope,
            )
            val status = registrationStatus(
                evaluation = evaluation,
                policy = policy,
                now = timeScope.now,
                statusValidator = statusValidator,
                anchors = trust.registrationStatus,
            )
            val checks = evaluation.checks(status)
            certificate to ValidationReport.registrationCertificate(checks, policy, timeScope.now)
        }
        // One request is made on behalf of one relying party: the WRPAC of an intermediary is associated to the one
        // relying party it acts for (CIR (EU) 2025/848, Annex I, point 16, and Annex IV, point 3(k), as amended by
        // CIR (EU) 2026/1730). ETSI TS 119 411-8 V1.1.1 defines no field for that association, so WRPRCs have to share
        // their subject instead. A WRPRC that does not link fails its own linkage, so only WRPRCs that all link are
        // compared
        val differentSubjects =
            registrations.all { (it.second.checks as RegistrationCertificateChecks).linkage == Passed } &&
                    registrations.map { it.first.payload.subjectIdentifier }.distinct().size > 1
        val checkedRegistration = if (registration == Passed && differentSubjects)
            Failed(InvalidRegistrationCertificateException("The WRPRCs of the request have different subjects"))
        else registration
        val report = ValidationReport.relyingParty(
            checks = RelyingPartyChecks(requestData = request.requestData, registration = checkedRegistration),
            accessCertificate = access.report,
            registrationCertificates = registrations.map { it.second },
            evaluatedAt = timeScope.now,
        )
        val untrustedRegistrations = registrations
            .filter { (it.second.checks as RegistrationCertificateChecks).parsing == Passed }
            .map { it.first.payload }
        val relyingParty = if (report.decision == ValidationDecision.ACCEPTED) {
            val identifier = access.evaluation.identifier
            ValidatedRelyingParty(
                accessCertificateChain = requireNotNull(access.chain),
                identifier = identifier,
                registrationCertificates = untrustedRegistrations,
                intermediated = identifier != null &&
                        untrustedRegistrations.any { it.isPresentedByIntermediary(identifier) },
            )
        } else null
        return RelyingPartyValidationResult(report, relyingParty, untrustedRegistrations)
    }

    /**
     * Evaluates every chain the request is authenticated with, and selects the first whose WRPAC is accepted and
     * links to every WRPRC of the request, else the first whose WRPAC is accepted, else the first one.
     */
    private suspend fun selectAccessCertificate(
        request: ExtractedRequest,
        requireIdentifier: Boolean,
        policy: ValidationPolicy,
        now: Instant,
    ): AccessCertificateCandidate {
        val timeScope = TimeScope(now, policy.timeLeeway)
        val registrations = request.registrationCertificates.keys.map { it.payload }
        val candidates = request.accessCertificateChains.ifEmpty { listOf(null) }.map { chain ->
            val evaluation = evaluateAccessCertificate(
                chain = chain,
                signature = request.signature,
                clientId = request.clientId,
                anchors = trust.accessCertificates,
                source = ACCESS_CERTIFICATE_PROVIDERS,
                timeScope = timeScope,
                requireIdentifier = requireIdentifier,
            )
            AccessCertificateCandidate(
                chain,
                evaluation,
                ValidationReport.accessCertificate(evaluation.checks, policy, now)
            )
        }
        val accepted = candidates.filter { it.report.decision == ValidationDecision.ACCEPTED }
        return accepted.firstOrNull { candidate ->
            val identifier = candidate.evaluation.identifier
            registrations.all { identifier != null && it.isLinkedTo(identifier) }
        } ?: accepted.firstOrNull() ?: candidates.first()
    }

    /** A JAR, signed with the leaf of its `x5c`, with one WRPRC in `verifier_info` for its DCQL query. */
    private suspend fun extractSigned(
        jws: JwsCompact<JwsHeader, *>?,
        parameters: AuthenticationRequestParameters?,
    ): ExtractedRequest {
        if (jws == null)
            return unsigned("The request is no signed authorization request")
        if (parameters == null)
            return unsupported("The request is no authorization request")
        val chain = catchingUnwrapped { jws.header.parseCertificateChain() }.getOrNull()
        val requestData = catchingUnwrapped {
            requireNotNull(parameters.clientId) { "The request has no client_id" }
            requireNotNull(parameters.dcqlQuery) { "The request has no DCQL query" }
        }
        val certificate = catchingUnwrapped<WrpRegistrationCertificate> {
            val verifierInfo = parameters.verifierInfo
                ?: throw MissingRegistrationCertificateException("The request has no verifier_info")
            WrpRegistrationCertificate.WrpJwtRegistrationCertificate(verifierInfo.parseSingleRegistrationCertificate())
        }
        val requests: List<WrpCredentialRequest>? =
            parameters.dcqlQuery?.credentials?.map { WrpCredentialRequest.WrpDcqlCredentialQuery(it) }
        return ExtractedRequest(
            accessCertificateChains = listOfNotNull(chain),
            signature = chain?.let { signatureCheck.verify(jws).outcome }
                ?: Blocked(IllegalArgumentException("The request transports no certificate chain")),
            clientId = parameters.clientId.orEmpty(),
            requestData = requestData.toOutcome(),
            registrationCertificates = certificate.map { wrprc -> requests?.let { mapOf(wrprc to it) }.orEmpty() },
        )
    }

    /**
     * An ISO mdoc request, every document request authenticated by one WRPAC over [sessionTranscript], each with
     * the WRPRC for it in `euWrprc`.
     */
    private suspend fun extractMdoc(
        deviceRequest: DeviceRequest,
        sessionTranscript: SessionTranscript,
    ): ExtractedRequest {
        if (deviceRequest.readerAuthAll.isNullOrEmpty() && deviceRequest.docRequests.all { it.readerAuth == null })
            return unsigned("The request has no reader authentication")
        val reader = ReaderAuthenticationVerifier()
            .authenticate(deviceRequest, sessionTranscript).getOrElse {
                return signedMdoc(deviceRequest, chains = emptyList(), signature = Failed(it))
            }
        if (reader.isPartial)
            return partlyAuthenticated(reader)
        return signedMdoc(deviceRequest, chains = reader.chains, signature = Passed)
    }

    /**
     * A signed mdoc request, signed with [chains] as [signature] tells, with its WRPRCs from `euWrprc`, which a failing
     * signature still reports, as untrusted.
     */
    private fun signedMdoc(
        deviceRequest: DeviceRequest,
        chains: List<CertificateChain>,
        signature: CheckOutcome,
    ) = ExtractedRequest(
        accessCertificateChains = chains,
        signature = signature,
        clientId = null,
        requestData = Passed,
        registrationCertificates = registrationCertificatesOf(deviceRequest),
    )

    /**
     * The WRPRCs in `euWrprc` of the document requests of [deviceRequest], each with the document requests that carry
     * it. Fails if no document request or only some carry one, or one can not be parsed.
     */
    private fun registrationCertificatesOf(
        deviceRequest: DeviceRequest,
    ): Result<Map<WrpRegistrationCertificate, List<WrpCredentialRequest>>> = catchingUnwrapped {
        if (deviceRequest.docRequests.all { it.itemsRequest.value.requestInfo?.euWrprc == null }) {
            throw MissingRegistrationCertificateException("No DocRequest contains a registration certificate")
        }
        deviceRequest.docRequests.map { docRequest ->
            val encoded = docRequest.itemsRequest.value.requestInfo?.euWrprc
                ?: throw InvalidRegistrationCertificateException(
                    "A DocRequest has no registration certificate, while others have one"
                )
            val certificate = catchingUnwrapped {
                val cose = coseCompliantSerializer.decodeFromByteArray<CoseSign1<CoseHeaderWrprc, ByteArray>>(encoded)
                WrpRegistrationCertificate.WrpCwtRegistrationCertificate(
                    cose = cose,
                    payload = parseWrprcCose(cose),
                )
            }.getOrElse { throw InvalidRegistrationCertificateException("A WRPRC can not be parsed", it) }
            certificate to WrpCredentialRequest.WrpDocRequest(docRequest)
        }.groupBy({ it.first }, { it.second })
    }

    /**
     * A request that is not signed, so there is no WRPAC whose signature could be verified, and no WRPRC is bound to
     * the request: its WRPRCs are not extracted, as anyone can copy them into a request.
     */
    private fun unsigned(message: String) = ExtractedRequest(
        accessCertificateChains = emptyList(),
        signature = NotApplicable,
        clientId = null,
        requestData = Failed(UnsupportedWrpRequestException(message)),
        registration = Blocked(),
        registrationCertificates = emptyMap(),
    )

    /**
     * A request [reader] authenticates only partly, so that the rest is not bound to the reader: its signature passes,
     * its request data fails.
     */
    private fun partlyAuthenticated(reader: AuthenticatedReader) = ExtractedRequest(
        accessCertificateChains = reader.chains,
        signature = Passed,
        clientId = null,
        requestData = Failed(UnsupportedWrpRequestException(reader.unauthenticatedMessage())),
        registration = Blocked(),
        registrationCertificates = emptyMap(),
    )

    /** Whether some document requests or the `deviceRequestInfo` of the request are not authenticated. */
    private val AuthenticatedReader.isPartial: Boolean
        get() = unauthenticatedDocRequests.isNotEmpty() || !deviceRequestInfoAuthenticated

    /** The message naming what is not authenticated, e.g. "No reader authentication covers the DocRequests at [1]". */
    private fun AuthenticatedReader.unauthenticatedMessage(): String = listOfNotNull(
        unauthenticatedDocRequests.takeIf { it.isNotEmpty() }?.let { "the DocRequests at $it" },
        "the deviceRequestInfo".takeIf { !deviceRequestInfoAuthenticated },
    ).joinToString(" and ", prefix = "No reader authentication covers ")

    private fun unsupported(message: String) = ExtractedRequest(
        accessCertificateChains = emptyList(),
        signature = Blocked(),
        clientId = null,
        requestData = Failed(UnsupportedWrpRequestException(message)),
        registration = Blocked(),
        registrationCertificates = emptyMap(),
    )

    /** What a request transports of its relying party. */
    private class ExtractedRequest(
        /** The chains the request is signed with, alternatives of one another, empty if it is not authenticated. */
        val accessCertificateChains: List<CertificateChain>,
        /** Whether the request is signed by the leaf of each of [accessCertificateChains]. */
        val signature: CheckOutcome,
        /** The client identifier of a JAR, `null` for mdoc reader authentication. */
        val clientId: String?,
        /** Whether the credential requests could be extracted from a request this validator supports. */
        val requestData: CheckOutcome,
        /** Whether the request carries its WRPRCs, and they could be parsed. */
        val registration: CheckOutcome,
        val registrationCertificates: Map<WrpRegistrationCertificate, List<WrpCredentialRequest>>,
    ) {
        /** With [registrationCertificates] as extracted: its outcome is the `registration`, a failure has none. */
        constructor(
            accessCertificateChains: List<CertificateChain>,
            signature: CheckOutcome,
            clientId: String?,
            requestData: CheckOutcome,
            registrationCertificates: Result<Map<WrpRegistrationCertificate, List<WrpCredentialRequest>>>,
        ) : this(
            accessCertificateChains = accessCertificateChains,
            signature = signature,
            clientId = clientId,
            requestData = requestData,
            registration = registrationCertificates.toOutcome(),
            registrationCertificates = registrationCertificates.getOrElse { emptyMap() },
        )
    }

    /** A chain the request is signed with, its evaluation, and the report of its WRPAC. */
    private class AccessCertificateCandidate(
        val chain: CertificateChain?,
        val evaluation: AccessCertificateEvaluation,
        val report: ValidationReport,
    )

    private companion object {
        const val ACCESS_CERTIFICATE_PROVIDERS = "WRPAC providers"
        const val REGISTRATION_CERTIFICATE_PROVIDERS = "WRPRC providers"
        const val VERIFIER_ATTESTERS = "verifier attesters"
        const val PRE_REGISTERED_CLIENTS = "pre-registered clients"
        const val CLIENT_IDENTIFIER_PREFIXES = "client identifier prefixes"
    }
}

/**
 * The [report] of validating the relying party of a request, see [RelyingPartyChecks], and the [relyingParty] if it
 * has been accepted. A failed `requestAuthorization` of a WRPRC carries an [UnregisteredRequestException], which
 * tells which credentials or claims are not registered.
 */
data class RelyingPartyValidationResult(
    val report: ValidationReport,
    val relyingParty: ValidatedRelyingParty?,
    /**
     * What the WRPRCs of the request say whose `parsing` passed, whatever the decision of [report], e.g. to show the
     * name and the purposes of a relying party next to the warning that its WRPRC is revoked. They are not verified
     * unless [relyingParty] is present: their signer may not be trusted, nor their status valid, nor they be issued
     * to the relying party that signed the request, so use them only to show them to the user, marked as such.
     */
    val untrustedRegistrations: List<WrpPayload> = emptyList(),
) {
    init {
        require(report.checks is RelyingPartyChecks) { "Report has to be a relying party report" }
        require((relyingParty != null) == (report.decision == ValidationDecision.ACCEPTED)) {
            "A relying party is present if and only if the report is accepted"
        }
        require(relyingParty == null || relyingParty.registrationCertificates == untrustedRegistrations) {
            "The registrations of an accepted relying party are the untrusted registrations too"
        }
    }
}

/** A wallet-relying party that passed every required check. */
data class ValidatedRelyingParty(
    val accessCertificateChain: CertificateChain,
    /**
     * The identifier in the WRPAC: of the relying party, which every WRPRC is issued to, or of the intermediary that
     * every WRPRC names, if [intermediated]. `null` for a reader without WRPRCs, accepted with
     * [RegistrationPolicy.ValidateIfPresent], whose certificate is no WRPAC.
     */
    val identifier: WrpacIdentifier?,
    /** What the relying party is registered for, e.g. to show its name and its purposes to the user. */
    val registrationCertificates: List<WrpPayload>,
    /**
     * Whether an intermediary authenticated the request with its own WRPAC ([accessCertificateChain], [identifier]),
     * on behalf of the relying party of [registrationCertificates] (ETSI TS 119 475 V1.2.1, 4.5, Table 10). A wallet
     * displays the information of the WRPAC (CIR (EU) 2024/2982, Article 3(5), as amended by CIR (EU) 2026/1731),
     * but not the trade names of the intermediary (ARF Annex 2, RPI_07), and logs both (ARF Annex 2, DASH_03).
     */
    val intermediated: Boolean = false,
)
