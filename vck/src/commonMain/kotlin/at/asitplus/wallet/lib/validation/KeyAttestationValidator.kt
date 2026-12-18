package at.asitplus.wallet.lib.validation

import at.asitplus.catchingUnwrapped
import at.asitplus.openid.KeyAttestationRequired
import at.asitplus.openid.OpenIdConstants.KEY_ATTESTATION_JWT_TYPE
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.wallet.lib.agent.TrustedCertificates
import at.asitplus.wallet.lib.agent.validation.TimeScope
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwtPayloadKeyAttestation
import at.asitplus.wallet.lib.validation.CheckOutcome.*
import kotlin.jvm.JvmOverloads
import kotlin.time.Instant

/**
 * Validates key attestations in JWT format (OpenID4VCI 1.0, D.1) of the EUDI Wallet ecosystem (EUDI TS3, 2.3.2),
 * e.g. in the proofs of credential requests, see [validate].
 */
class KeyAttestationValidator @JvmOverloads constructor(
    /**
     * Anchors of the wallet providers, e.g. the issuance anchors of the wallet providers list (`LoteProfile.WALLET`).
     * Without them, trust in wallet providers is blocked.
     */
    private val walletProviderAnchors: TrustedCertificates? = null,
    /**
     * Anchors of the signers of the status lists of key storage components, e.g. the revocation anchors of the
     * wallet providers list. Without them, their signers can not be authorized.
     */
    private val walletProviderStatusAnchors: TrustedCertificates? = null,
    /** Resolves and validates `key_storage_status`. Without a resolver, the status is blocked. */
    private val statusValidator: StatusValidator = StatusValidator(),
    private val signatureCheck: SignatureCheck = SignatureCheck(),
) {

    /** Whether the status of key storage components can be resolved, see [statusValidator]. */
    val resolvesStatus: Boolean
        get() = statusValidator.resolvesStatus

    /**
     * Validates [attestation] under [policy] at [evaluatedAt]:
     *  - `parsing`: `typ` is `key-attestation+jwt`, `alg` an asymmetric signature algorithm (OpenID4VCI 1.0, D.1)
     *    of [supportedAlgorithms] (F.4: "acceptable per local policy"), `attested_keys` is not empty, `exp` is present
     *    if it is [embedded] in a `jwt` proof (D.1), and `key_storage`, `certification`, and `key_storage_status`
     *    are present (EUDI TS3, 2.3.2);
     *  - `signature`: with the signing certificate in `x5c` (EUDI TS3, 2.2.2.2);
     *  - `trust`: the signing certificate is one of [walletProviderAnchors] (ETSI TS 119 472-3 V1.1.1,
     *    CRED-REQ-PROC-4.6.2.1-01; CIR (EU) 2024/2979 as amended by CIR (EU) 2026/1731, Article 6(1), Annex Ib,
     *    TR_KA-5), regardless of the certificates transported with it, or it is not self-signed and leads to one of
     *    them through intermediate certificates in `x5c`, which contains the anchor only as its last certificate, if
     *    at all (EUDI TS3, 2.2.2.2; OpenID4VC HAIP 1.0, 4.5.1);
     *  - `timeliness`: `iat` is not in the future, `exp` and `key_storage_status.exp` are not in the past, the latter
     *    being how long the wallet provider maintains the status (EUDI TS3, 2.4.1);
     *  - `status`: `key_storage_status.status`, resolved only if the key attestation is valid otherwise
     *    (draft-ietf-oauth-status-list-21, 8.3), signed by an anchor of [walletProviderStatusAnchors];
     *  - `nonce`: [nonce], as the protocol checks the `nonce` claim, e.g. against the `c_nonce` of the issuer;
     *  - `keyStorage`: `key_storage` contains one of the values of `key_storage` of [requirements], and
     *    `user_authentication` one of `user_authentication`, each of them only if [requirements] lists values, as
     *    these are the values "accepted by the Credential Issuer" (OpenID4VCI 1.0, 12.2.4), which "SHOULD evaluate
     *    these key attestations to ensure the cryptographic keys meet their security requirements" (D); not applicable
     *    without requirements.
     */
    @JvmOverloads
    suspend fun validate(
        attestation: JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>,
        policy: ValidationPolicy,
        evaluatedAt: Instant,
        embedded: Boolean,
        nonce: CheckOutcome,
        supportedAlgorithms: Collection<JwsAlgorithm.Signature>,
        requirements: KeyAttestationRequired? = null,
    ): KeyAttestationValidationResult {
        val timeScope = TimeScope(evaluatedAt, policy.timeLeeway)
        val payload = attestation.payload
        val verification = signatureCheck.verify(attestation)
        val withoutStatus = KeyAttestationChecks(
            parsing = catchingUnwrapped { attestation.requireWellFormed(embedded, supportedAlgorithms) }.toOutcome(),
            signature = if (verification.certificateChain == null) {
                Failed(IllegalArgumentException("The key attestation transports no certificate in x5c"))
            } else verification.outcome,
            trust = walletProviderTrust(verification.certificateChain, walletProviderAnchors, timeScope),
            timeliness = payload.timeliness(timeScope),
            status = StatusValidation(NotApplicable, emptyList(), NotApplicable),
            nonce = nonce,
            keyStorage = payload.keyStorageOutcome(requirements),
        )
        val status = walletProviderStatus(
            status = payload.keyStorageStatus?.status,
            artifact = "key attestation",
            otherwiseAccepted = withoutStatus.meets(policy.copy(status = StatusPolicy.Skip)),
            statusValidator = statusValidator,
            statusAnchors = walletProviderStatusAnchors,
            policy = policy,
            evaluatedAt = evaluatedAt,
        )
        val checks = withoutStatus.copy(status = status)
        val report = ValidationReport.keyAttestation(checks, policy, evaluatedAt)
        val attestedKeys = if (report.decision == ValidationDecision.ACCEPTED) {
            payload.attestedKeys.map { it.toPublicKey() }
        } else null
        return KeyAttestationValidationResult(report, attestedKeys)
    }

    private fun JwsCompact<JwsHeaderRfc7515, JwtPayloadKeyAttestation>.requireWellFormed(
        embedded: Boolean,
        supportedAlgorithms: Collection<JwsAlgorithm.Signature>,
    ) {
        require(header.type == KEY_ATTESTATION_JWT_TYPE) { "invalid typ: ${header.type}" }
        val algorithm = header.algorithm
        require(algorithm is JwsAlgorithm.Signature && algorithm in supportedAlgorithms) {
            "unsupported key attestation alg: $algorithm"
        }
        require(payload.attestedKeys.isNotEmpty()) { "key attestation contains no attested_keys" }
        payload.attestedKeys.forEach { val _ = it.toPublicKey() }
        require(!embedded || payload.expiration != null) { "key attestation in a jwt proof contains no exp" }
        require(!payload.keyStorage.isNullOrEmpty()) { "key attestation contains no key_storage" }
        require(!payload.certification.isNullOrBlank()) { "key attestation contains no certification" }
        requireNotNull(payload.keyStorageStatus) { "key attestation contains no key_storage_status" }
    }

    private fun JwtPayloadKeyAttestation.keyStorageOutcome(requirements: KeyAttestationRequired?): CheckOutcome {
        val acceptedStorage = requirements?.keyStorage
        val acceptedAuthentication = requirements?.userAuthentication
        if (acceptedStorage == null && acceptedAuthentication == null) return NotApplicable
        fun Collection<String>?.accepted(accepted: Collection<String>?) =
            accepted == null || orEmpty().any { it in accepted }
        return when {
            !keyStorage.accepted(acceptedStorage) ->
                Failed(IllegalArgumentException("key_storage contains none of the accepted values"))

            !userAuthentication.accepted(acceptedAuthentication) ->
                Failed(IllegalArgumentException("user_authentication contains none of the accepted values"))

            else -> Passed
        }
    }

    private fun JwtPayloadKeyAttestation.timeliness(timeScope: TimeScope): CheckOutcome = with(timeScope) {
        val expiration = expiration
        val statusExpiration = keyStorageStatus?.expiration
        fun failed(message: String) =
            Failed(TimelinessException(message, now, notBefore = issuedAt, notAfter = expiration))
        val validity = ValidityPeriod(notBefore = issuedAt, notAfter = expiration).check(timeScope, "key attestation")
        when {
            validity != Passed -> validity
            statusExpiration != null && statusExpiration.isTooEarly() ->
                failed("key_storage_status expiration in past: $statusExpiration")

            else -> Passed
        }
    }
}

/** The [report] of a key attestation, and the [attestedKeys] if it has been accepted. */
data class KeyAttestationValidationResult(
    val report: ValidationReport,
    val attestedKeys: List<PublicKey>?,
) {
    init {
        require(report.checks is KeyAttestationChecks) { "Report has to be a key attestation report" }
        require((attestedKeys != null) == (report.decision == ValidationDecision.ACCEPTED)) {
            "Attested keys are present if and only if the report is accepted"
        }
    }
}
