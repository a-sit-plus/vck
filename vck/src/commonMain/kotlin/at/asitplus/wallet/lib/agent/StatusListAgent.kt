package at.asitplus.wallet.lib.agent

import at.asitplus.catching
import at.asitplus.iso.CoseHeaderLegacy
import at.asitplus.openid.truncateToSeconds
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseContentType
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.wallet.lib.DefaultZlibService
import at.asitplus.wallet.lib.ZlibService
import at.asitplus.wallet.lib.cbor.CoseHeaderCertificate
import at.asitplus.wallet.lib.cbor.CoseHeaderKeyIdForKeyMaterial
import at.asitplus.wallet.lib.cbor.SignCose
import at.asitplus.wallet.lib.cbor.SignCoseFun
import at.asitplus.wallet.lib.data.StatusListCwt
import at.asitplus.wallet.lib.data.StatusListJwt
import at.asitplus.wallet.lib.data.StatusListToken
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.IdentifierList
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.IdentifierListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.MediaTypes
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationList
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationList.Kind.IDENTIFIER_LIST
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationList.Kind.STATUS_LIST
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListAggregation
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListInfo
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.StatusListTokenPayload
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.agents.ReferencedTokenStore
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.agents.communication.primitives.StatusListTokenMediaType
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.primitives.PositiveDuration
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.primitives.TokenStatus
import at.asitplus.wallet.lib.data.rfc3986.UniformResourceIdentifier
import at.asitplus.wallet.lib.extensions.toStatusList
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.jws.SignJwtFun
import io.github.aakira.napier.Napier
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.encodeToByteArray
import kotlin.jvm.JvmOverloads
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

/**
 * An agent that implements [StatusListIssuer] for a Status Issuer in the sense of
 * [Token Status List (TSL)](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html).
 */
class StatusListAgent @JvmOverloads constructor(
    /** Should either be [PublishedKeyMaterial] or contain a certificate, so clients can look up the key. */
    private val keyMaterial: KeyMaterial = EphemeralKeyWithSelfSignedCert.createBlocking(),
    private val issuerCredentialStore: ReferencedTokenStore = InMemoryIssuerCredentialStore(),
    private val statusListBaseUrl: String = "https://wallet.a-sit.at/backend/credentials/status",
    private val identifierListBaseUrl: String = "https://wallet.a-sit.at/backend/credentials/identifier",
    private val statusListAggregationUrl: String? = null,
    private val identifierListAggregationUrl: String? = null,
    private val zlibService: ZlibService = DefaultZlibService(),
    private val revocationListLifetime: Duration = 48.hours,
    private val clock: Clock = Clock.System,
    private val timePeriodProvider: TimePeriodProvider = FixedTimePeriodProvider,
    private val signStatusListJwt: SignJwtFun<JwsHeaderRfc7515, StatusListTokenPayload> =
        SignJwt(keyMaterial, JwsHeaderCertOrJwk()),
    private val signStatusListCwt: SignCoseFun<ByteArray> =
        SignCose(keyMaterial, CoseHeaderKeyIdForKeyMaterial(), CoseHeaderCertificate()),
) : StatusListIssuer {

    /**
     * Wraps the revocation information from [issuerCredentialStore] into a Status List Token,
     * returns a JWS representation of that.
     *
     * JWT only supports [RevocationList.Kind.STATUS_LIST]
     */
    override suspend fun issueStatusListJwt(
        time: Instant?,
        kind: RevocationList.Kind
    ): JwsCompact<JwsHeaderRfc7515, StatusListTokenPayload> =
        issueStatusListJwt(time.toTimePeriod(), kind)

    /**
     * Wraps the revocation information from [issuerCredentialStore] into a Status List Token,
     * returns a CWS representation of that.
     */
    override suspend fun issueStatusListCwt(
        time: Instant?,
        kind: RevocationList.Kind
    ): CoseSign1<CoseHeaderLegacy, ByteArray> =
        issueStatusListCwt(time.toTimePeriod(), kind)

    override suspend fun issueStatusListJwt(
        timePeriod: Int,
        kind: RevocationList.Kind
    ): JwsCompact<JwsHeaderRfc7515, StatusListTokenPayload> =
        catching {
            require(kind == STATUS_LIST) { "JWT only supports revocation list kind StatusList" }
        }.transform {
            signStatusListJwt(
                type = MediaTypes.STATUSLIST_JWT,
                payload = buildStatusListTokenPayload(timePeriod, kind),
                serializer = StatusListTokenPayload.serializer(),
            )
        }.getOrElse {
            throw IllegalStateException("Status token could not be created.", it)
        }

    override suspend fun issueStatusListCwt(timePeriod: Int, kind: RevocationList.Kind) =
        with(buildStatusListTokenPayload(timePeriod, kind)) {
            signStatusListCwt(
                header = CoseHeaderLegacy(type = CoseContentType.MediaType(kind.mediaType())),
                unprotectedLabels = setOf(),
                payload = coseCompliantSerializer.encodeToByteArray(this),
                serializer = ByteArraySerializer(),
            ).getOrElse {
                throw IllegalStateException("Status token could not be created", it)
            }
        }

    private fun RevocationList.Kind.mediaType(): String = when (this) {
        STATUS_LIST -> MediaTypes.Application.STATUSLIST_CWT
        IDENTIFIER_LIST -> MediaTypes.Application.IDENTIFIERLIST_CWT
    }

    /**
     * Wraps the revocation information from [issuerCredentialStore] into a Token Payload
     */
    private fun buildStatusListTokenPayload(
        timePeriod: Int?,
        kind: RevocationList.Kind
    ): StatusListTokenPayload = StatusListTokenPayload(
        revocationList = buildRevocationList(timePeriod, kind),
        issuedAt = clock.now().truncateToSeconds(),
        timeToLive = PositiveDuration(revocationListLifetime),
        subject = UniformResourceIdentifier(
            when (kind) {
                STATUS_LIST -> getStatusListUrlFor(timePeriod ?: timePeriodProvider.getCurrentTimePeriod(clock))
                IDENTIFIER_LIST -> getIdentifierListUrlFor(timePeriod ?: timePeriodProvider.getCurrentTimePeriod(clock))
            }
        ),
    )

    /**
     * Returns a status list, where the entry at "revocationListIndex" (of the credential) is INVALID if it is revoked
     */
    override fun buildRevocationList(
        timePeriod: Int?,
        kind: RevocationList.Kind
    ): RevocationList = when (kind) {
        STATUS_LIST -> issuerCredentialStore
            .getStatusListView(timePeriod ?: timePeriodProvider.getCurrentTimePeriod(clock))
            .toStatusList(zlibService, statusListAggregationUrl)

        IDENTIFIER_LIST -> IdentifierList(
            identifiers = issuerCredentialStore.getRawIdentifierList(
                timePeriod ?: timePeriodProvider.getCurrentTimePeriod(clock)
            ),
            aggregationUri = identifierListAggregationUrl
        )
    }


    /**
     * Sets the status of one specific credential to [TokenStatus.Invalid].
     * Returns true if this credential has been revoked.
     */
    override fun revokeCredentialByIndex(timePeriod: Int, statusListIndex: ULong): Boolean =
        issuerCredentialStore.setStatus(timePeriod, statusListIndex, TokenStatus.Invalid)

    /**
     * Sets the status of one specific credential to [TokenStatus.Invalid].
     * Returns true if this credential has been revoked.
     */
    override fun revokeCredentialByIdentifier(timePeriod: Int, identifier: ByteArray): Boolean =
        issuerCredentialStore.revokeIdentifier(timePeriod, identifier)

    override suspend fun provideStatusListToken(
        acceptedContentTypes: List<StatusListTokenMediaType>,
        time: Instant?,
        kind: RevocationList.Kind
    ): Pair<StatusListTokenMediaType, StatusListToken> {
        val preferredType = acceptedContentTypes.firstOrNull()
            ?: throw IllegalArgumentException("Argument `acceptedContentTypes` must contain at least one item.")
        Napier.i("provideStatusListToken: media_type=$preferredType, kind=$kind, time=$time")

        return preferredType to when (preferredType) {
            StatusListTokenMediaType.Jwt -> StatusListJwt(issueStatusListJwt(time, kind), resolvedAt = clock.now())
            StatusListTokenMediaType.Cwt -> StatusListCwt(issueStatusListCwt(time, kind), resolvedAt = clock.now())
        }
    }

    override suspend fun provideStatusListAggregation() = StatusListAggregation(
        statusLists = compileCurrentStatusLists().map {
            UniformResourceIdentifier(it)
        }
    )

    override suspend fun provideIdentifierListAggregation() = StatusListAggregation(
        statusLists = compileCurrentIdentifierLists().map {
            UniformResourceIdentifier(it)
        }
    )

    private fun compileCurrentStatusLists(): List<String> {
        val list = mutableListOf<String>()
        for (timePeriod in timePeriodProvider.getRelevantTimePeriods(clock)) {
            if (timePeriodProvider.getCurrentTimePeriod(clock) == timePeriod
                || issuerCredentialStore.getStatusListView(timePeriod).isNotEmpty()
            ) {
                list.add(getStatusListUrlFor(timePeriod))
            }
        }
        return list
    }

    private fun compileCurrentIdentifierLists(): List<String> {
        val list = mutableListOf<String>()
        for (timePeriod in timePeriodProvider.getRelevantTimePeriods(clock)) {
            if (timePeriodProvider.getCurrentTimePeriod(clock) == timePeriod
                || issuerCredentialStore.getRawIdentifierList(timePeriod).isNotEmpty()
            ) {
                list.add(getIdentifierListUrlFor(timePeriod))
            }
        }
        return list
    }

    private fun getStatusListUrlFor(timePeriod: Int) = statusListBaseUrl.let {
        it + (if (!it.endsWith('/')) "/" else "") + timePeriod
    }

    private fun getIdentifierListUrlFor(timePeriod: Int) = identifierListBaseUrl.let {
        it + (if (!it.endsWith('/')) "/" else "") + timePeriod
    }

    fun Instant?.toTimePeriod() = this?.let {
        timePeriodProvider.getTimePeriodFor(it)
    } ?: timePeriodProvider.getCurrentTimePeriod(clock)

    /** Provide a status reference to be included in a [Issuer.IssuedCredential]. */
    suspend fun provideStatusReference(
        credential: CredentialToBeIssued.Iso,
        issuanceDate: Instant
    ): RevocationListInfo {
        val timePeriod = timePeriodProvider.getTimePeriodFor(issuanceDate)
        val reference = issuerCredentialStore.storeReferencedToken(credential, timePeriod).getOrThrow()
        return when (credential.revocationKind) {
            STATUS_LIST -> StatusListInfo(
                index = reference.statusListIndex,
                uri = UniformResourceIdentifier(getStatusListUrlFor(timePeriod)),
            )

            IDENTIFIER_LIST -> IdentifierListInfo(
                identifier = reference.id.encodeToByteArray(),
                uri = UniformResourceIdentifier(getIdentifierListUrlFor(timePeriod)),
                certificate = keyMaterial.getCertificate()?.asn1?.toDer()
            )
        }
    }

    /** Provide a status reference to be included in a [Issuer.IssuedCredential]. */
    suspend fun provideStatusReference(
        credential: CredentialToBeIssued,
        issuanceDate: Instant
    ): RevocationListInfo {
        val timePeriod = timePeriodProvider.getTimePeriodFor(issuanceDate)
        val reference = issuerCredentialStore.storeReferencedToken(credential, timePeriod).getOrThrow()
        return StatusListInfo(
            index = reference.statusListIndex,
            uri = UniformResourceIdentifier(getStatusListUrlFor(timePeriod)),
        )
    }
}
