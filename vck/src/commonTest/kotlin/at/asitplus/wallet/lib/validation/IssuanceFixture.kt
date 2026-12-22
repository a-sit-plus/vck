package at.asitplus.wallet.lib.validation

import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.KeyAuthorization
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.signum.indispensable.cosef.io.coseCompliantSerializer
import at.asitplus.wallet.lib.agent.CredentialToBeIssued
import at.asitplus.wallet.lib.agent.DummyCredentialDataProvider
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.HolderKeyType
import at.asitplus.wallet.lib.agent.InMemoryIssuerCredentialStore
import at.asitplus.wallet.lib.agent.Issuer.IssuedCredential
import at.asitplus.wallet.lib.agent.IssuerAgent
import at.asitplus.wallet.lib.agent.StatusListAgent
import at.asitplus.wallet.lib.agent.TestCertificateAuthority
import at.asitplus.wallet.lib.agent.validation.StatusListTokenResolver
import at.asitplus.wallet.lib.cbor.CoseHeaderCertificate
import at.asitplus.wallet.lib.cbor.CoseHeaderNone
import at.asitplus.wallet.lib.cbor.SignCose
import at.asitplus.wallet.lib.data.ConstantIndex
import at.asitplus.wallet.lib.data.ConstantIndex.CredentialRepresentation
import at.asitplus.wallet.lib.data.StatusListJwt
import at.asitplus.wallet.lib.data.VerifiableCredential
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.data.rfc.tokenStatusList.RevocationListInfo
import at.asitplus.wallet.lib.data.rfc3986.toUri
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.SignJwt
import io.kotest.matchers.nulls.shouldNotBeNull
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant
import kotlinx.serialization.encodeToByteArray
import kotlinx.serialization.json.JsonObject

internal val scheme = ConstantIndex.AtomicAttribute2023

/** How long before now the certificate of the issuer of an [Issuance] became valid, and how long after it expires. */
internal val issuerCertificateValidity = 10.days

/**
 * An issuer and a status list issuer, each with a certificate of their own authority, and a holder with a key of
 * [holderKeyType]. The issuer may have signed credentials since [issuerCertificateValidity] before now.
 */
internal class Issuance(
    val issuerCa: TestCertificateAuthority,
    val statusCa: TestCertificateAuthority,
    private val holderKeyType: HolderKeyType = HolderKeyType.DEFAULT,
) {
    lateinit var holderKey: EphemeralKeyWithoutCert
    private val store = InMemoryIssuerCredentialStore()
    lateinit var statusListAgent: StatusListAgent
    lateinit var issuer: IssuerAgent

    suspend fun setUp() = apply {
        holderKey = holderKeyType.create()
        statusListAgent = StatusListAgent(keyMaterial = statusCa.issue(), issuerCredentialStore = store)
        issuer = IssuerAgent(
            keyMaterial = issuerCa.issue(
                validFrom = Clock.System.now() - issuerCertificateValidity,
                validity = issuerCertificateValidity * 2,
            ),
            issuerCredentialStore = store,
            identifier = "https://issuer.example.com/".toUri(),
            statusListAgent = statusListAgent,
        )
    }

    val trustAnchors
        get() = CredentialTrustScopes(
            CredentialTrustScope(
                credentialIdentifiers = setOf(scheme.sdJwtType, scheme.isoDocType),
                source = "test issuers",
                issuance = { setOf(issuerCa.certificate) },
                status = { setOf(statusCa.certificate) },
            )
        )

    val statusTokens
        get() = StatusListTokenResolver { StatusListJwt(statusListAgent.issueStatusListJwt(), Clock.System.now()) }

    fun validator(clock: Clock = Clock.System) = CredentialValidator(
        trustAnchors = trustAnchors,
        statusValidator = StatusValidator(statusTokens),
        clock = clock,
    )

    /**
     * A validator trusting only the authorities of another issuance, so that it rejects the credentials of this one for
     * their untrusted issuer and status list signer, although they are intact.
     */
    suspend fun untrustingValidator() = issuance().validator()

    suspend fun issue(representation: CredentialRepresentation): IssuedCredential = issuer.issueCredential(
        DummyCredentialDataProvider.getCredential(holderKey.publicKey, scheme, representation).getOrThrow()
    ).getOrThrow()

    /**
     * Issues like [issue] by the same issuer and status list, but issued [issuedAgo] before now, and valid until
     * [expiration] if given, e.g. in the past for an expired credential.
     */
    suspend fun issue(
        representation: CredentialRepresentation,
        issuedAgo: Duration,
        expiration: Instant? = null,
    ): IssuedCredential = IssuerAgent(
        keyMaterial = issuer.keyMaterial,
        issuerCredentialStore = store,
        clock = object : Clock {
            override fun now() = Clock.System.now() - issuedAgo
        },
        identifier = "https://issuer.example.com/".toUri(),
        statusListAgent = statusListAgent,
    ).issueCredential(
        DummyCredentialDataProvider.getCredential(holderKey.publicKey, scheme, representation).getOrThrow()
            .let { if (expiration == null) it else it.withExpiration(expiration) }
    ).getOrThrow()

    /** Issues an mdoc whose device key may sign or MAC the data elements of [keyAuthorizations]. */
    suspend fun issueMdoc(keyAuthorizations: KeyAuthorization?): IssuedCredential.Iso = issuer.issueCredential(
        (DummyCredentialDataProvider.getCredential(holderKey.publicKey, scheme, CredentialRepresentation.ISO_MDOC)
            .getOrThrow() as CredentialToBeIssued.Iso).copy(keyAuthorizations = keyAuthorizations)
    ).getOrThrow() as IssuedCredential.Iso

    /** An mdoc whose MSO has no `deviceKeyInfo`, i.e. that is not bound to a holder key. */
    suspend fun issueNonKeyBoundMdoc(): IssuerSigned = issueMdocWithMso { it.copy(deviceKeyInfo = null) }

    /** An mdoc whose MSO is signed again after [transform], e.g. to one that [IssuerAgent] does not issue. */
    suspend fun issueMdocWithMso(transform: (MobileSecurityObject) -> MobileSecurityObject): IssuerSigned {
        val issued = issueMdoc(keyAuthorizations = null).issuerSigned
        val mso = transform(issued.issuerAuth.payload.shouldNotBeNull())
        val issuerAuth = SignCose<CoseHeaderMdoc, MobileSecurityObject>(
            issuer.keyMaterial, CoseHeaderMdoc, CoseHeaderNone(), CoseHeaderCertificate()
        )(null, mso, MobileSecurityObject.serializer()).getOrThrow()
        return IssuerSigned.fromIssuerSignedLists(issued.namespaces.shouldNotBeNull(), issuerAuth)
    }

    fun context(identifier: String? = null) = CredentialValidationContext(
        expectedHolderKeys = setOf(holderKey.publicKey),
        expectedCredentialIdentifier = identifier,
    )
}

internal suspend fun issuance(holderKeyType: HolderKeyType = HolderKeyType.DEFAULT) =
    Issuance(TestCertificateAuthority(), TestCertificateAuthority(), holderKeyType).setUp()

private fun CredentialToBeIssued.withExpiration(expiration: Instant): CredentialToBeIssued = when (this) {
    is CredentialToBeIssued.VcJwt -> copy(expiration = expiration)
    is CredentialToBeIssued.VcSd -> copy(expiration = expiration)
    is CredentialToBeIssued.Iso -> copy(expiration = expiration)
}

internal fun IssuedCredential.input(): CredentialValidationInput = when (this) {
    is IssuedCredential.VcJwt -> CredentialValidationInput.VcJwt(signedVcJws.raw.toString())
    is IssuedCredential.VcSdJwt -> CredentialValidationInput.SdJwtVc(signedSdJwtVc.serialize())
    is IssuedCredential.Iso -> CredentialValidationInput.IsoMdoc(coseCompliantSerializer.encodeToByteArray(issuerSigned))
}

internal fun IssuedCredential.status(): RevocationListInfo = when (this) {
    is IssuedCredential.VcJwt -> vc.credentialStatus
    is IssuedCredential.VcSdJwt -> sdJwtVc.statusElement
    is IssuedCredential.Iso -> issuerSigned.issuerAuth.payload?.status
}.shouldNotBeNull()

/** The issued SD-JWT with every disclosure, its issuer-signed payload changed by [change] and signed again. */
internal suspend fun Issuance.sdJwtWithPayload(change: (JsonObject) -> JsonObject): String {
    val issued = (issue(CredentialRepresentation.SD_JWT) as IssuedCredential.VcSdJwt).signedSdJwtVc
    val jws = SignJwt<JsonObject>(issuer.keyMaterial, JwsHeaderCertOrJwk())(
        JwsContentTypeConstants.SD_JWT,
        change(issued.jws.getPayload<JsonObject>()),
        JsonObject.serializer(),
    ).getOrThrow().raw
    return (listOf(jws.toString()) + issued.rawDisclosures).joinToString("~", postfix = "~")
}

/** The issued VC-JWT, its credential changed by [vc] and then its JWT claims by [jwt], signed again. */
internal suspend fun Issuance.vcJwtWithPayload(
    vc: (VerifiableCredential) -> VerifiableCredential = { it },
    jwt: (VerifiableCredentialJws) -> VerifiableCredentialJws = { it },
): String {
    val issued = (issue(CredentialRepresentation.PLAIN_JWT) as IssuedCredential.VcJwt).signedVcJws.payload
    return SignJwt<VerifiableCredentialJws>(issuer.keyMaterial, JwsHeaderCertOrJwk())(
        JwsContentTypeConstants.JWT,
        jwt(issued.copy(vc = vc(issued.vc))),
        VerifiableCredentialJws.serializer(),
    ).getOrThrow().raw.toString()
}
