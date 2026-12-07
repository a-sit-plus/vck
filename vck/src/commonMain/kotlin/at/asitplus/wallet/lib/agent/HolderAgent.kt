package at.asitplus.wallet.lib.agent

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.iso.DeviceRequest
import at.asitplus.openid.dcql.DCQLQuery
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.wallet.lib.agent.SubjectCredentialStore.StoreEntry
import at.asitplus.wallet.lib.agent.validation.TimeScope
import at.asitplus.wallet.lib.data.CredentialPresentation
import at.asitplus.wallet.lib.data.CredentialPresentationRequest
import at.asitplus.wallet.lib.data.CredentialScheme
import at.asitplus.wallet.lib.data.IsoMdocCredentialScheme
import at.asitplus.wallet.lib.data.SdJwtCredentialScheme
import at.asitplus.wallet.lib.data.VcJwtCredentialScheme
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.procedures.dcql.DCQLQueryAdapter
import at.asitplus.wallet.lib.procedures.iso.DeviceRequestAdapter
import at.asitplus.wallet.lib.validation.CheckOutcome
import at.asitplus.wallet.lib.validation.CredentialStorageResult
import at.asitplus.wallet.lib.validation.CredentialValidationContext
import at.asitplus.wallet.lib.validation.CredentialValidationInput
import at.asitplus.wallet.lib.validation.CredentialValidationResult
import at.asitplus.wallet.lib.validation.CredentialValidator
import at.asitplus.wallet.lib.validation.HolderBindingPolicy
import at.asitplus.wallet.lib.validation.StatusPolicy
import at.asitplus.wallet.lib.validation.TrustPolicy
import at.asitplus.wallet.lib.validation.ValidatedCredential
import at.asitplus.wallet.lib.validation.ValidationPolicy
import at.asitplus.wallet.lib.validation.ValidityPeriod
import at.asitplus.wallet.lib.validation.firstRejection
import at.asitplus.wallet.lib.validation.validityPeriod
import io.github.aakira.napier.Napier
import kotlinx.serialization.encodeToByteArray
import kotlin.jvm.JvmOverloads
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * An agent that only implements [Holder], i.e. it can receive credentials from other agents
 * and present credentials to other agents.
 *
 * With one [KeyMaterial], all credentials are bound to that key. With a [HolderKeyResolver], each credential may have
 * its own key, which is resolved when presenting it.
 */
class HolderAgent private constructor(
    /** `null` for a holder with a [HolderKeyResolver]. */
    private val singleKey: KeyMaterial?,
    override val holderKeyResolver: HolderKeyResolver,
    private val subjectCredentialStore: SubjectCredentialStore,
    private val verifiablePresentationFactory: VerifiablePresentationFactory,
    private val credentialValidator: CredentialValidator,
) : Holder {

    /**
     * A holder whose credentials are all bound to [keyMaterial].
     *
     * @param credentialValidator Validates credentials before they are stored, see [storeCredentialBoundTo].
     * Configure it with the trust anchors per credential type and the status list token resolver;
     * without trust anchors, it can check integrity only, i.e. with [TrustPolicy.IntegrityOnly] in the policy passed
     * to [storeCredentialBoundTo].
     */
    @Suppress("UNUSED_PARAMETER")
    @Deprecated(
        "Use the constructor taking a holderKeyResolver, e.g. HolderKeyResolver.single(keyMaterial)," +
                "and without orderingValidator"
    )
    @JvmOverloads
    constructor(
        keyMaterial: KeyMaterial,
        subjectCredentialStore: SubjectCredentialStore = InMemorySubjectCredentialStore(),
        verifiablePresentationFactory: VerifiablePresentationFactory =
            VerifiablePresentationFactory(holderKeyResolver = HolderKeyResolver.single(keyMaterial)),
        credentialValidator: CredentialValidator = CredentialValidator(),
        orderingValidator: CredentialValidator = credentialValidator,
    ) : this(
        singleKey = keyMaterial,
        holderKeyResolver = HolderKeyResolver.single(keyMaterial),
        subjectCredentialStore = subjectCredentialStore,
        verifiablePresentationFactory = verifiablePresentationFactory,
        credentialValidator = credentialValidator,
    )

    /**
     * A holder whose credentials may each have their own key, found by [holderKeyResolver]. Pass the resolver by name,
     * as a trailing lambda would also match this constructor. Storing a credential needs its expected keys, see
     * [prepareCredentialStorageBoundTo] and [storeCredentialBoundTo].
     *
     * @param credentialValidator Validates credentials before they are stored, see [storeCredentialBoundTo].
     * Configure it with the trust anchors per credential type and the status list token resolver;
     * without trust anchors, it can check integrity only, i.e. with [TrustPolicy.IntegrityOnly] in the policy passed
     * to [storeCredentialBoundTo].
     */
    @JvmOverloads
    constructor(
        holderKeyResolver: HolderKeyResolver,
        subjectCredentialStore: SubjectCredentialStore = InMemorySubjectCredentialStore(),
        verifiablePresentationFactory: VerifiablePresentationFactory =
            VerifiablePresentationFactory(holderKeyResolver = holderKeyResolver),
        credentialValidator: CredentialValidator = CredentialValidator(),
    ) : this(
        singleKey = null,
        holderKeyResolver = holderKeyResolver,
        subjectCredentialStore = subjectCredentialStore,
        verifiablePresentationFactory = verifiablePresentationFactory,
        credentialValidator = credentialValidator,
    )

    /** The one key of this holder. Fails for a holder with a [HolderKeyResolver]. */
    @Deprecated("A holder may use a different key for every credential, use holderKeyResolver")
    override val keyMaterial: KeyMaterial
        get() = singleKey ?: throw UnsupportedOperationException(
            "This holder has been constructed with a HolderKeyResolver, use holderKeyResolver"
        )

    private val presentationResponseCreator = PresentationResponseCreator(verifiablePresentationFactory)

    /**
     * The checks [storeCredential] has always made: issuer trust only if trust anchors are configured, and neither
     * time nor status, which are checked when credentials are used.
     */
    private val compatibilityPolicy = ValidationPolicy(
        trust = if (credentialValidator.hasTrustAnchors) TrustPolicy.RequireAuthorizedSigner
        else TrustPolicy.IntegrityOnly,
        status = StatusPolicy.Skip,
        timeLeeway = 300.seconds,
        requireTimeliness = false,
    )

    /**
     * Stores the verifiable credential in [credential] if it parses and validates,
     * and returns it for future reference.
     *
     * Validates with [storeCredentialBoundTo] under the checks this has always made, see [compatibilityPolicy], and
     * fails with the cause of the first check that rejects the credential.
     *
     * This expects the key of a holder with one key. It takes no expected keys, as it is part of [Holder], so it fails
     * for a holder with a [HolderKeyResolver]. Use [storeCredentialBoundTo] instead, with the proof keys of the
     * credential's request as the expected holder keys, and the policy of the checks this makes:
     * [TrustPolicy.IntegrityOnly], or [TrustPolicy.RequireAuthorizedSigner] if the [credentialValidator] has trust
     * anchors, [StatusPolicy.Skip], a `timeLeeway` of 5 minutes, and `requireTimeliness = false`. Unlike this, it does
     * not fail for a rejected credential: the result is successful, without [CredentialStorageResult.storedEntry].
     */
    @Deprecated(
        "Only a holder built with one key can expect its key: use HolderAgent.storeCredentialBoundTo with the " +
                "expected holder keys"
    )
    override suspend fun storeCredential(
        credential: Holder.StoreCredentialInput,
        renewalInfo: CredentialRenewalInfo?
    ) = catching {
        val result = storeCredentialBoundTo(
            credential = credential,
            policy = compatibilityPolicy,
            expectedHolderKeys = defaultExpectedHolderKeys(compatibilityPolicy),
            renewalInfo = renewalInfo,
        ).getOrThrow()
        result.storedEntry ?: throw result.validation.report.firstRejection()
            ?: IllegalStateException("The credential has not been stored")
    }

    /**
     * Validates [credential] under [policy], bound to one of [expectedHolderKeys] whatever
     * [ValidationPolicy.holderBinding] says, unless it is [HolderBindingPolicy.RequireNoKey], and of the type of its
     * scheme, and stores it only if it is accepted, see [CredentialStorageResult].
     * A rejected credential is a successful result with its report; only persisting fails.
     *
     * [expectedHolderKeys] are the keys the credential may be bound to, e.g. the proof keys of its request (OpenID4VCI
     * 1.0, 8.2; ARF ISSU_06). Without any, the holder binding check is blocked.
     *
     * To let the user decide about a rejected credential, use [prepareCredentialStorageBoundTo] instead.
     */
    @JvmOverloads
    suspend fun storeCredentialBoundTo(
        credential: Holder.StoreCredentialInput,
        policy: ValidationPolicy,
        expectedHolderKeys: Set<PublicKey>,
        renewalInfo: CredentialRenewalInfo? = null,
    ): KmmResult<CredentialStorageResult> = catching {
        storeAccepted(
            prepareCredentialStorageBoundTo(credential, policy, expectedHolderKeys, renewalInfo).getOrThrow()
        ).getOrThrow()
    }

    /**
     * Validates [credential] under [policy] like [storeCredentialBoundTo], but stores nothing yet, e.g. as the last
     * step of issuance, so that the wallet can show the report to the user, e.g. an untrusted issuer or missing
     * required claims (see [ValidationPolicy.requiredClaims]). Then store it with [storeAccepted], or, if the user
     * accepts a rejected report, with [storeAfterUserConsent]. Fails only if the credential can not be validated at
     * all.
     *
     * The credential has to be bound to one of [expectedHolderKeys], see [storeCredentialBoundTo].
     */
    @JvmOverloads
    suspend fun prepareCredentialStorageBoundTo(
        credential: Holder.StoreCredentialInput,
        policy: ValidationPolicy,
        expectedHolderKeys: Set<PublicKey>,
        renewalInfo: CredentialRenewalInfo? = null,
    ): KmmResult<PreparedCredentialStorage> = catching {
        validate(credential, policy, expectedHolderKeys).let {
            Napier.i("prepareCredentialStorage: ${credential::class.simpleName}, decision=${it.report.decision}")
            Napier.v(it.report.firstRejection()) { "prepareCredentialStorage: $credential, report=${it.report}" }
            PreparedCredentialStorage(credential, it, renewalInfo, it.boundKey())
        }
    }

    /**
     * Validates the encoded credential [input] of the type of [scheme], e.g. as received from a credential issuer, like
     * [prepareCredentialStorageBoundTo], and decodes it only once: the credential to store is the one that has been
     * validated, e.g. an mdoc with exactly the bytes the issuer signed. Its [PreparedCredentialStorage.credential] is
     * `null` if it is not intact, as it can never be stored then.
     *
     * The credential has to be bound to one of [expectedHolderKeys], usually the proof keys of its request (OpenID4VCI
     * 1.0, 8.2; ARF ISSU_06), see [storeCredentialBoundTo].
     *
     * Fails if [scheme] does not support the representation of [input].
     */
    @JvmOverloads
    suspend fun prepareCredentialStorageBoundTo(
        input: CredentialValidationInput,
        scheme: CredentialScheme,
        policy: ValidationPolicy,
        expectedHolderKeys: Set<PublicKey>,
        renewalInfo: CredentialRenewalInfo? = null,
    ): KmmResult<PreparedCredentialStorage> = catching {
        val validation = credentialValidator.validate(
            input = input,
            policy = policy.boundToHolder(),
            context = CredentialValidationContext(scheme.credentialIdentifier(input), expectedHolderKeys)
        )
        Napier.i("prepareCredentialStorage: ${input::class.simpleName}, decision=${validation.report.decision}")
        Napier.v(validation.report.firstRejection()) { "prepareCredentialStorage: $input, report=${validation.report}" }
        PreparedCredentialStorage(
            credential = validation.unacceptedCredential?.let { input.toStoreCredentialInput(it, scheme) },
            validation = validation,
            renewalInfo = renewalInfo,
            holderKey = validation.boundKey(),
        )
    }

    /**
     * Validates [credential] under [policy], bound to the key of this holder, see [storeCredentialBoundTo]. Fails for a
     * holder with a [HolderKeyResolver], which has no key of its own to expect.
     */
    @Deprecated(
        "Only a holder with one key can expect its key; use storeCredentialBoundTo with the expected holder keys"
    )
    @JvmOverloads
    suspend fun storeCredentialWithReport(
        credential: Holder.StoreCredentialInput,
        policy: ValidationPolicy,
        renewalInfo: CredentialRenewalInfo? = null,
    ): KmmResult<CredentialStorageResult> = catching {
        storeCredentialBoundTo(credential, policy, defaultExpectedHolderKeys(policy), renewalInfo).getOrThrow()
    }

    /**
     * Validates [credential] under [policy], bound to the key of this holder, see [prepareCredentialStorageBoundTo].
     * Fails for a holder with a [HolderKeyResolver], which has no key of its own to expect.
     */
    @Deprecated(
        "Only a holder with one key can expect its key; use prepareCredentialStorageBoundTo with the expected " +
                "holder keys"
    )
    @JvmOverloads
    suspend fun prepareCredentialStorage(
        credential: Holder.StoreCredentialInput,
        policy: ValidationPolicy,
        renewalInfo: CredentialRenewalInfo? = null,
    ): KmmResult<PreparedCredentialStorage> = catching {
        prepareCredentialStorageBoundTo(credential, policy, defaultExpectedHolderKeys(policy), renewalInfo)
            .getOrThrow()
    }

    /**
     * Validates the encoded credential [input] of the type of [scheme], bound to the key of this holder, see
     * [prepareCredentialStorageBoundTo]. Fails for a holder with a [HolderKeyResolver], which has no key of its own to
     * expect.
     */
    @Deprecated(
        "Only a holder with one key can expect its key; use prepareCredentialStorageBoundTo with the expected " +
                "holder keys"
    )
    @JvmOverloads
    suspend fun prepareCredentialStorage(
        input: CredentialValidationInput,
        scheme: CredentialScheme,
        policy: ValidationPolicy,
        renewalInfo: CredentialRenewalInfo? = null,
    ): KmmResult<PreparedCredentialStorage> = catching {
        prepareCredentialStorageBoundTo(input, scheme, policy, defaultExpectedHolderKeys(policy), renewalInfo)
            .getOrThrow()
    }

    /**
     * Prepares a credential that could not be decoded from its transfer encoding, e.g. the base64url encoding of an
     * mdoc in an OpenID4VCI credential response, so that it is reported like every other credential: rejected
     * under [policy], see [CredentialValidator.rejectUndecodable], and never stored.
     */
    @JvmOverloads
    fun rejectUndecodable(
        cause: Throwable,
        policy: ValidationPolicy,
        renewalInfo: CredentialRenewalInfo? = null,
    ): PreparedCredentialStorage = PreparedCredentialStorage(
        credential = null,
        validation = credentialValidator.rejectUndecodable(cause, policy.boundToHolder()),
        renewalInfo = renewalInfo,
        holderKey = null,
    )

    /**
     * Stores the credential of [prepared] only if its report is accepted, see [CredentialStorageResult]. A rejected
     * credential is a successful result without a stored entry; only persisting fails.
     */
    suspend fun storeAccepted(
        prepared: PreparedCredentialStorage,
    ): KmmResult<CredentialStorageResult> = catching {
        Napier.i("storeAccepted: decision=${prepared.validation.report.decision}")
        Napier.v(prepared.validation.report.firstRejection()) { "storeAccepted: ${prepared.validation.report}" }
        CredentialStorageResult(
            validation = prepared.validation,
            storedEntry = prepared.validation.credential?.let {
                prepared.requireHolder()
                subjectCredentialStore.storeCredential(
                    StoreEntry.fromPreparedCredential(prepared).getOrThrow()
                ).getOrThrow()
            })
    }

    /**
     * Stores the credential of [prepared] after the user has seen and accepted its report, also if it is rejected, as
     * long as only checks the policy may relax are not satisfied, i.e. its
     * [unacceptedCredential][at.asitplus.wallet.lib.validation.CredentialValidationResult.unacceptedCredential] is
     * present: its issuer may be untrusted, it may be expired or revoked, or miss required claims. Fails for a
     * credential that is not intact, e.g. with an invalid signature or bound to another key, which no user can accept.
     */
    suspend fun storeAfterUserConsent(
        prepared: PreparedCredentialStorage,
    ): KmmResult<CredentialStorageResult> = catching {
        Napier.i("storeAfterUserConsent: decision=${prepared.validation.report.decision}")
        Napier.v(prepared.validation.report.firstRejection()) { "storeAfterUserConsent: ${prepared.validation.report}" }
        prepared.validation.unacceptedCredential
            ?: throw prepared.validation.report.firstRejection()
                ?: IllegalArgumentException("The credential is not intact")
        prepared.requireHolder()
        CredentialStorageResult(
            validation = prepared.validation,
            storedEntry = subjectCredentialStore.storeCredential(
                StoreEntry.fromPreparedCredential(prepared).getOrThrow()
            ).getOrThrow()
        )
    }

    /** The credential's key is still a key of this holder; it may have been deleted since it was prepared. */
    private suspend fun PreparedCredentialStorage.requireHolder() {
        // Not holder-bound, which only HolderBindingPolicy.RequireNoKey accepts
        val key = holderKey ?: return
        holderKeyResolver.resolve(key).getOrElse {
            throw IllegalArgumentException("The credential has been prepared for another holder", it)
        }
    }

    /** The key of the intact credential, `null` if it isn't intact or isn't holder-bound. */
    private fun CredentialValidationResult.boundKey(): PublicKey? = when (val credential = unacceptedCredential) {
        is ValidatedCredential.VcJwt -> credential.credential.holderKey()
        is ValidatedCredential.SdJwtVc -> credential.credential.holderKey()
        is ValidatedCredential.IsoMdoc -> credential.issuerSigned.issuerAuth.payload?.holderKey()
        null -> null
    }

    private suspend fun validate(
        credential: Holder.StoreCredentialInput,
        policy: ValidationPolicy,
        expectedHolderKeys: Set<PublicKey>,
    ): CredentialValidationResult = when (credential) {
        is Holder.StoreCredentialInput.Vc -> credentialValidator.validate(
            input = CredentialValidationInput.VcJwt(credential.vcJws),
            policy = policy.boundToHolder(),
            context = CredentialValidationContext(credential.scheme.vcType, expectedHolderKeys)
        )

        is Holder.StoreCredentialInput.SdJwt -> credentialValidator.validate(
            input = CredentialValidationInput.SdJwtVc(credential.vcSdJwt),
            policy = policy.boundToHolder(),
            context = CredentialValidationContext(credential.scheme.sdJwtType, expectedHolderKeys),
        )

        // Validates the encoding, which is what presentations of the credential carry
        is Holder.StoreCredentialInput.Iso -> credentialValidator.validate(
            input = CredentialValidationInput.IsoMdoc(coseCompliantSerializer.encodeToByteArray(credential.issuerSigned)),
            policy = policy.boundToHolder(),
            context = CredentialValidationContext(credential.scheme.isoDocType, expectedHolderKeys),
        )
    }

    /**
     * The key a credential has to be bound to if the caller gives none: the key of a holder with one key. A holder with
     * a [HolderKeyResolver] has none, which is the caller's mistake, unless [policy] needs no key.
     */
    private fun defaultExpectedHolderKeys(policy: ValidationPolicy): Set<PublicKey> =
        singleKey?.let { setOf(it.publicKey) } ?: run {
            check(policy.holderBinding == HolderBindingPolicy.RequireNoKey) {
                "A holder with a HolderKeyResolver needs the expected holder keys of a credential: use " +
                        "prepareCredentialStorageBoundTo or storeCredentialBoundTo"
            }
            emptySet()
        }

    /** A stored credential is bound to a key of this holder, or to none under [HolderBindingPolicy.RequireNoKey]. */
    private fun ValidationPolicy.boundToHolder() = copy(
        holderBinding = if (holderBinding == HolderBindingPolicy.RequireNoKey)
            HolderBindingPolicy.RequireNoKey
        else
            HolderBindingPolicy.RequireExpectedKey
    )

    private fun CredentialScheme.credentialIdentifier(input: CredentialValidationInput): String = when (input) {
        is CredentialValidationInput.VcJwt -> vcType
        is CredentialValidationInput.SdJwtVc -> sdJwtType
        is CredentialValidationInput.IsoMdoc -> isoDocType
    } ?: throw IllegalArgumentException("Scheme $this does not support the representation of ${input::class.simpleName}")
        .also { Napier.v { "prepareCredentialStorage: scheme $this does not support $input" } }

    /** The credential of [input] to store, from what its validation decoded, see [prepareCredentialStorage]. */
    private fun CredentialValidationInput.toStoreCredentialInput(
        validated: ValidatedCredential,
        scheme: CredentialScheme,
    ): Holder.StoreCredentialInput = when (this) {
        is CredentialValidationInput.VcJwt -> Holder.StoreCredentialInput.Vc(
            signedVcJws = JwsCompact<JwsHeaderRfc7515, VerifiableCredentialJws>(compact),
            vcJws = compact,
            scheme = scheme as VcJwtCredentialScheme,
        )

        is CredentialValidationInput.SdJwtVc -> Holder.StoreCredentialInput.SdJwt(
            signedSdJwtVc = (validated as ValidatedCredential.SdJwtVc).decoded.sdJwtSigned,
            vcSdJwt = compact,
            scheme = scheme as SdJwtCredentialScheme,
        )

        is CredentialValidationInput.IsoMdoc -> Holder.StoreCredentialInput.Iso(
            issuerSigned = (validated as ValidatedCredential.IsoMdoc).issuerSigned,
            scheme = scheme as IsoMdocCredentialScheme,
        )
    }

    /**
     * Gets a list of all stored credentials, with a revocation status.
     */
    override suspend fun getCredentials(): Collection<StoreEntry>? =
        subjectCredentialStore.getCredentials().getOrNull()

    /**
     * All stored credentials by preference: those valid now first (not expired, and not before their validity), then
     * those of selectively disclosable types, then the oldest first, in the order they are stored otherwise.
     */
    private suspend fun getValidCredentialsByPriority(): List<StoreEntry>? {
        // Once for all credentials, as a comparator has to compare each pair alike throughout the sort
        val timeScope = TimeScope(Clock.System.now(), Duration.ZERO)
        return getCredentials()?.sortedWith(
            compareBy<StoreEntry> { !it.isValidIn(timeScope) }
                .thenBy { !it.isSelectivelyDisclosable() }
                .thenBy { it.issuedAt() }
        )
    }

    private fun StoreEntry.isSelectivelyDisclosable() = when (this) {
        is StoreEntry.Vc -> false
        is StoreEntry.SdJwt -> true
        is StoreEntry.Iso -> true
    }

    private fun StoreEntry.issuedAt() = when (this) {
        is StoreEntry.Vc -> this.vc.notBefore
        is StoreEntry.SdJwt -> this.sdJwt.issuedAt ?: this.sdJwt.notBefore ?: Instant.DISTANT_FUTURE
        is StoreEntry.Iso -> this.issuerSigned.issuerAuth
            .payload?.validityInfo?.validFrom ?: Instant.DISTANT_FUTURE
    }

    /**
     * Whether [TimeScope.now] is within the validity period of this credential, as the [credentialValidator] checks its
     * timeliness, see [ValidityPeriod.check]. A credential that does not claim one, e.g. an mdoc whose MSO can not be
     * read, counts as valid.
     */
    private fun StoreEntry.isValidIn(timeScope: TimeScope): Boolean = when (this) {
        is StoreEntry.Vc -> vc.validityPeriod
        is StoreEntry.SdJwt -> sdJwt.validityPeriod
        is StoreEntry.Iso -> issuerSigned.issuerAuth.payload?.validityPeriod ?: ValidityPeriod(null, null)
    }.check(timeScope, "credential") is CheckOutcome.Passed

    override suspend fun createDefaultPresentation(
        request: PresentationRequestParameters,
        credentialPresentationRequest: CredentialPresentationRequest,
    ): KmmResult<PresentationResponseParameters> = catching {
        createPresentation(
            request = request,
            credentialPresentation = matchPresentationRequestAgainstCredentialStore(credentialPresentationRequest).getOrThrow()
                .toDefaultCredentialPresentation().getOrThrow()
        ).getOrThrow()
    }


    /** Matches any supported presentation request while preserving its request-specific result type. */
    override suspend fun matchPresentationRequestAgainstCredentialStore(
        presentationRequest: CredentialPresentationRequest,
    ): KmmResult<CredentialMatchingResult<StoreEntry>> = catching {
        Napier.i("matchPresentationRequestAgainstCredentialStore: ${presentationRequest::class.simpleName}")
        Napier.v { "matchPresentationRequestAgainstCredentialStore: $presentationRequest" }
        when (presentationRequest) {
            is CredentialPresentationRequest.DCQLRequest -> DCQLMatchingResult(
                presentationRequest = presentationRequest,
                matchingResult = matchDCQLQueryAgainstCredentialStore(
                    dcqlQuery = presentationRequest.dcqlQuery,
                ).getOrThrow(),
            )

            is CredentialPresentationRequest.IsoDeviceRetrieval -> IsoDeviceRetrievalMatchingResult(
                presentationRequest = presentationRequest,
                matchingResult = matchDeviceRetrievalAgainstCredentialStore(
                    deviceRequest = presentationRequest.deviceRequest,
                ).getOrThrow(),
            )
        }
    }

    override suspend fun createPresentation(
        request: PresentationRequestParameters,
        credentialPresentation: CredentialPresentation,
    ): KmmResult<PresentationResponseParameters> = presentationResponseCreator.create(
        request = request,
        credentialPresentation = credentialPresentation,
    ).also {
        Napier.i("createPresentation: ${credentialPresentation::class.simpleName}, success=${it.isSuccess}")
        Napier.v(it.exceptionOrNull()) { "createPresentation: $request, $credentialPresentation" }
    }

    suspend fun matchDeviceRetrievalAgainstCredentialStore(
        deviceRequest: DeviceRequest,
    ): KmmResult<HolderIsoDeviceRetrievalQueryMatchingResult<StoreEntry>> = catching {
        val credentials = getValidCredentialsByPriority()
            ?: throw PresentationException("Credentials could not be retrieved from the store")
        HolderIsoDeviceRetrievalQueryMatchingResult(
            deviceRequestMatchingResult = DeviceRequestAdapter(deviceRequest).select(credentials),
            credentials = credentials,
            deviceRequest = deviceRequest,
        )
    }

    private suspend fun matchDCQLQueryAgainstCredentialStore(
        dcqlQuery: DCQLQuery,
    ): KmmResult<HolderDCQLQueryMatchingResult<StoreEntry>> = catching {
        val credentials = getValidCredentialsByPriority()
            ?: throw PresentationException("Credentials could not be retrieved from the store")
        HolderDCQLQueryMatchingResult(
            dcqlQueryMatchingResult = DCQLQueryAdapter(dcqlQuery).select(credentials),
            credentials = credentials,
            dcqlQuery = dcqlQuery,
        )
    }

}

