package at.asitplus.wallet.lib.agent

/*
 * Software Name : VC-K
 * SPDX-FileCopyrightText: Copyright (c) A-SIT Plus GmbH
 * SPDX-License-Identifier: Apache-2.0
 *
 * Modifications: Extract credentialSubject id from a JsonElement
 * SPDX-FileCopyrightText: Copyright (c) Orange Business
 *
 * This software is distributed under the Apache License 2.0,
 * see the "LICENSE" file for more details
 */

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.iso.CoseHeaderMdoc
import at.asitplus.iso.DeviceKeyInfo
import at.asitplus.iso.IssuerSigned
import at.asitplus.iso.MobileSecurityObject
import at.asitplus.iso.ValidityInfo
import at.asitplus.iso.ValueDigest
import at.asitplus.iso.ValueDigestList
import at.asitplus.openid.truncateToSeconds
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.toJsonWebKey
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.wallet.lib.agent.SdJwtCreator.toSdJsonObject
import at.asitplus.wallet.lib.cbor.CoseHeaderCertificate
import at.asitplus.wallet.lib.cbor.CoseHeaderNone
import at.asitplus.wallet.lib.cbor.SignCose
import at.asitplus.wallet.lib.cbor.SignCoseFun
import at.asitplus.wallet.lib.data.VerifiableCredential
import at.asitplus.wallet.lib.data.VerifiableCredentialJws
import at.asitplus.wallet.lib.data.VerifiableCredentialSdJwt
import at.asitplus.wallet.lib.data.ktx.extractId
import at.asitplus.wallet.lib.data.rfc3986.UniformResourceIdentifier
import at.asitplus.wallet.lib.jws.ConfirmationClaim
import at.asitplus.wallet.lib.jws.JwsContentTypeConstants
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.JwsHeaderSdJwtVc
import at.asitplus.wallet.lib.jws.SdJwtSigned
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.jws.SignJwtExt
import at.asitplus.wallet.lib.jws.SignJwtExtFun
import at.asitplus.wallet.lib.jws.SignJwtFun
import at.asitplus.wallet.mdl.MDL_DOCTYPE
import at.asitplus.wallet.sdjwt.HolderKeyBinding
import com.benasher44.uuid.uuid4
import io.github.aakira.napier.Napier
import io.github.z4kn4fein.semver.Version
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlin.jvm.JvmOverloads
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Instant

/**
 * An agent that implements [Issuer], i.e., it issues credentials for other agents.
 */
class IssuerAgent constructor(
    /** Key material used to sign credentials in [signIssuedVc], [signIssuedSdJwt], [signMobileSecurityObject]. */
    override val keyMaterial: KeyMaterial = EphemeralKeyWithoutCert.createBlocking(),
    private val issuerCredentialStore: IssuerCredentialStore = InMemoryIssuerCredentialStore(),
    /** The time at which credentials are issued, and valid from. */
    private val clock: Clock = Clock.System,
    override val cryptoAlgorithms: Set<SignatureAlgorithm> = setOf(keyMaterial.signatureAlgorithm),
    /** The identifier used in `issuer` properties of credentials (JWT VC and SD JWT). */
    private val identifier: UniformResourceIdentifier,
    private val signIssuedSdJwt: SignJwtExtFun<JwsHeaderSdJwtVc, JsonObject> =
        SignJwtExt(keyMaterial, JwsHeaderCertOrJwk(), JwsHeaderSdJwtVc),
    private val signIssuedVc: SignJwtFun<JwsHeaderRfc7515, VerifiableCredentialJws> =
        SignJwt(keyMaterial, JwsHeaderCertOrJwk()),
    private val signMobileSecurityObject: SignCoseFun<CoseHeaderMdoc, MobileSecurityObject> =
        SignCose(keyMaterial, CoseHeaderMdoc, CoseHeaderNone(), CoseHeaderCertificate()),
    /** Source for random bytes, i.e., salts for selective-disclosure items. */
    private val randomSource: RandomSource = RandomSource.Secure,
    /** Set if we want to set the `status` claim of issued credentials to point to a Status List */
    private val statusListAgent: StatusListAgent? = StatusListAgent(
        issuerCredentialStore = issuerCredentialStore as? InMemoryIssuerCredentialStore ?: InMemoryIssuerCredentialStore(),
    )
) : Issuer {

    @JvmOverloads
    internal constructor(
        identifier: String,
        keyMaterial: KeyMaterial = EphemeralKeyWithoutCert.createBlocking(),
        issuerCredentialStore: IssuerCredentialStore = InMemoryIssuerCredentialStore(),
        clock: Clock = Clock.System,
        cryptoAlgorithms: Set<SignatureAlgorithm> = setOf(keyMaterial.signatureAlgorithm),
        signIssuedSdJwt: SignJwtExtFun<JwsHeaderSdJwtVc, JsonObject> =
            SignJwtExt(keyMaterial, JwsHeaderCertOrJwk(), JwsHeaderSdJwtVc),
        signIssuedVc: SignJwtFun<JwsHeaderRfc7515, VerifiableCredentialJws> =
            SignJwt(keyMaterial, JwsHeaderCertOrJwk()),
        signMobileSecurityObject: SignCoseFun<CoseHeaderMdoc, MobileSecurityObject> =
            SignCose(keyMaterial, CoseHeaderMdoc, CoseHeaderNone(), CoseHeaderCertificate()),
        randomSource: RandomSource = RandomSource.Secure,
        statusListAgent: StatusListAgent? = StatusListAgent(
            issuerCredentialStore = issuerCredentialStore as? InMemoryIssuerCredentialStore
                ?: InMemoryIssuerCredentialStore(),
        ),
    ) : this(
        keyMaterial = keyMaterial,
        issuerCredentialStore = issuerCredentialStore,
        clock = clock,
        cryptoAlgorithms = cryptoAlgorithms,
        identifier = UniformResourceIdentifier(identifier),
        signIssuedSdJwt = signIssuedSdJwt,
        signIssuedVc = signIssuedVc,
        signMobileSecurityObject = signMobileSecurityObject,
        randomSource = randomSource,
        statusListAgent = statusListAgent,
    )

    /** Issues credentials backdated by [issuanceOffset], whether it is negative or not. */
    @Deprecated("Credentials are not backdated anymore, pass a clock to issue them with another date")
    constructor(
        keyMaterial: KeyMaterial = EphemeralKeyWithoutCert.createBlocking(),
        issuerCredentialStore: IssuerCredentialStore = InMemoryIssuerCredentialStore(),
        clock: Clock = Clock.System,
        issuanceOffset: Duration,
        cryptoAlgorithms: Set<SignatureAlgorithm> = setOf(keyMaterial.signatureAlgorithm),
        identifier: UniformResourceIdentifier,
        signIssuedSdJwt: SignJwtExtFun<JwsHeaderSdJwtVc, JsonObject> =
            SignJwtExt(keyMaterial, JwsHeaderCertOrJwk(), JwsHeaderSdJwtVc),
        signIssuedVc: SignJwtFun<JwsHeaderRfc7515, VerifiableCredentialJws> =
            SignJwt(keyMaterial, JwsHeaderCertOrJwk()),
        signMobileSecurityObject: SignCoseFun<CoseHeaderMdoc, MobileSecurityObject> =
            SignCose(keyMaterial, CoseHeaderMdoc, CoseHeaderNone(), CoseHeaderCertificate()),
        randomSource: RandomSource = RandomSource.Secure,
        statusListAgent: StatusListAgent? = StatusListAgent(
            issuerCredentialStore = issuerCredentialStore as? InMemoryIssuerCredentialStore
                ?: InMemoryIssuerCredentialStore(),
        ),
    ) : this(
        keyMaterial = keyMaterial,
        issuerCredentialStore = issuerCredentialStore,
        clock = clock.backdatedBy(issuanceOffset),
        cryptoAlgorithms = cryptoAlgorithms,
        identifier = identifier,
        signIssuedSdJwt = signIssuedSdJwt,
        signIssuedVc = signIssuedVc,
        signMobileSecurityObject = signMobileSecurityObject,
        randomSource = randomSource,
        statusListAgent = statusListAgent,
    )

    /** Issues credentials backdated by [issuanceOffsetMilliseconds], whether it is negative or not. */
    @Deprecated("Credentials are not backdated anymore, pass a clock to issue them with another date")
    @JvmOverloads
    internal constructor(
        identifier: String,
        keyMaterial: KeyMaterial = EphemeralKeyWithoutCert.createBlocking(),
        issuerCredentialStore: IssuerCredentialStore = InMemoryIssuerCredentialStore(),
        clock: Clock = Clock.System,
        issuanceOffsetMilliseconds: Long,
        cryptoAlgorithms: Set<SignatureAlgorithm> = setOf(keyMaterial.signatureAlgorithm),
        signIssuedSdJwt: SignJwtExtFun<JwsHeaderSdJwtVc, JsonObject> =
            SignJwtExt(keyMaterial, JwsHeaderCertOrJwk(), JwsHeaderSdJwtVc),
        signIssuedVc: SignJwtFun<JwsHeaderRfc7515, VerifiableCredentialJws> =
            SignJwt(keyMaterial, JwsHeaderCertOrJwk()),
        signMobileSecurityObject: SignCoseFun<CoseHeaderMdoc, MobileSecurityObject> =
            SignCose(keyMaterial, CoseHeaderMdoc, CoseHeaderNone(), CoseHeaderCertificate()),
        randomSource: RandomSource = RandomSource.Secure,
        statusListAgent: StatusListAgent? = StatusListAgent(
            issuerCredentialStore = issuerCredentialStore as? InMemoryIssuerCredentialStore
                ?: InMemoryIssuerCredentialStore(),
        ),
    ) : this(
        keyMaterial = keyMaterial,
        issuerCredentialStore = issuerCredentialStore,
        clock = clock.backdatedBy(issuanceOffsetMilliseconds.milliseconds),
        cryptoAlgorithms = cryptoAlgorithms,
        identifier = identifier,
        signIssuedSdJwt = signIssuedSdJwt,
        signIssuedVc = signIssuedVc,
        signMobileSecurityObject = signMobileSecurityObject,
        randomSource = randomSource,
        statusListAgent = statusListAgent,
    )

    /**
     * Wraps the credential-to-be-issued in [credential] into a single instance of [CredentialToBeIssued],
     * according to the representation, i.e., it essentially signs the credential with the issuer key.
     */
    override suspend fun issueCredential(
        credential: CredentialToBeIssued,
    ): KmmResult<Issuer.IssuedCredential> = catching {
        Napier.i("issueCredential: ${credential.logSummary()}")
        Napier.v { "issueCredential: $credential" }
        val issuanceDate = clock.now().truncateToSeconds()
        when (credential) {
            is CredentialToBeIssued.Iso -> issueMdoc(credential, issuanceDate)
            is CredentialToBeIssued.VcJwt -> issueVc(credential, issuanceDate)
            is CredentialToBeIssued.VcSd -> issueVcSd(credential, issuanceDate)
        }
    }

    private suspend fun issueMdoc(
        credential: CredentialToBeIssued.Iso,
        issuanceDate: Instant,
    ): Issuer.IssuedCredential {
        credential.requireHolderKeyBindingOfScheme()
        // "An mDL shall be a key-bound mdoc" (ISO/IEC FDIS 18013-5:2026, 12.3)
        require(credential.scheme.isoDocType != MDL_DOCTYPE || credential.subjectPublicKey != null) {
            "An mDL has to be bound to a device key"
        }
        val certificate = keyMaterial.getCertificate()?.tbsCertificate
        // "the 'signed' date is within the validity period of the certificate" (ISO/IEC FDIS 18013-5:2026, 11.8.1)
        require(certificate == null || issuanceDate in certificate.validFrom..certificate.validUntil) {
            "Can not sign at $issuanceDate with a certificate valid from ${certificate?.validFrom} " +
                    "until ${certificate?.validUntil}"
        }
        // "shall not use fractions of seconds", and be "equal or earlier than the value of the notAfter element in the
        // leaf certificate" (ISO/IEC FDIS 18013-5:2026, 11.3.4)
        val expirationDate = listOfNotNull(
            credential.expiration,
            certificate?.validUntil,
        ).min().truncateToSeconds()
        val deviceKeyInfo = credential.subjectPublicKey?.let { subjectPublicKey ->
            val coseKey = catching { subjectPublicKey.coseKey }
                .getOrElse { throw IllegalStateException("Could not create subject COSE key", it) }
            DeviceKeyInfo(coseKey, credential.keyAuthorizations)
        }
        val mso = MobileSecurityObject(
            parsedVersion = Version(1, 0),
            digest = credential.digest,
            valueDigests = mapOf(
                credential.scheme.isoNamespace to ValueDigestList(credential.issuerSignedItems.map {
                    ValueDigest.fromIssuerSignedItem(it, credential.scheme.isoNamespace, credential.digest)
                })
            ),
            deviceKeyInfo = deviceKeyInfo,
            docType = credential.scheme.isoDocType,
            validityInfo = ValidityInfo(
                signed = issuanceDate,
                validFrom = issuanceDate,
                validUntil = expirationDate,
            ),
            status = statusListAgent?.provideStatusReference(credential, issuanceDate)
        )
        val issuerSigned = IssuerSigned.fromIssuerSignedItems(
            namespacedItems = mapOf(credential.scheme.isoNamespace to credential.issuerSignedItems),
            issuerAuth = signMobileSecurityObject(
                type = null,
                payload = mso,
                serializer = MobileSecurityObject.serializer(),
            ).getOrThrow(),
        )
        return Issuer.IssuedCredential.Iso(
            issuerSigned = issuerSigned,
            scheme = credential.scheme,
            subjectPublicKey = credential.subjectPublicKey,
            userInfo = credential.userInfo
        ).also {
            issuerCredentialStore.onCredentialIssued(it)
        }
    }

    private suspend fun issueVc(
        credential: CredentialToBeIssued.VcJwt,
        issuanceDate: Instant,
    ): Issuer.IssuedCredential {
        credential.requireHolderKeyBindingOfScheme()
        val vcId = "urn:uuid:${uuid4()}"
        val expirationDate = credential.expiration
        val vc = VerifiableCredential(
            id = vcId,
            issuer = identifier.string,
            issuanceDate = issuanceDate,
            expirationDate = expirationDate,
            credentialStatus = statusListAgent?.provideStatusReference(credential, issuanceDate),
            credentialSubject = credential.subject,
            credentialType = credential.scheme.vcType,
        )
        val vcJws = vc.toJws()
        require(credential.subjectPublicKey != null || !vcJws.isHolderBound()) {
            "The subject must not be a did:key, as the credential is not bound to a holder key"
        }

        val vcInJws = signIssuedVc(
            type = JwsContentTypeConstants.JWT,
            payload = vcJws,
            serializer = VerifiableCredentialJws.serializer(),
        ).getOrElse {
            throw IllegalStateException("Could not sign VC", it)
        }
        return Issuer.IssuedCredential.VcJwt(
            vc = vc,
            signedVcJws = vcInJws,
            scheme = credential.scheme,
            subjectPublicKey = credential.subjectPublicKey,
            userInfo = credential.userInfo,
        ).also {
            issuerCredentialStore.onCredentialIssued(it)
        }
    }

    private suspend fun issueVcSd(
        credential: CredentialToBeIssued.VcSd,
        issuanceDate: Instant,
    ): Issuer.IssuedCredential {
        credential.requireHolderKeyBindingOfScheme()
        require(credential.subjectPublicKey != null || credential.claims.none { it.name == "cnf" }) {
            "The claims must not contain cnf, as the credential is not bound to a holder key"
        }
        val expirationDate = credential.expiration
        val subjectId = credential.subjectPublicKey?.didEncoded // TODO not necessarily!
        val (sdJwt, disclosures) = credential.claims.toSdJsonObject(randomSource, credential.sdAlgorithm)
        val cnf = credential.subjectPublicKey?.let { ConfirmationClaim(jsonWebKey = it.toJsonWebKey()) }
        val vcSdJwt = VerifiableCredentialSdJwt(
            subject = subjectId,
            notBefore = issuanceDate,
            issuer = identifier.string,
            expiration = expirationDate,
            issuedAt = issuanceDate,
            verifiableCredentialType = credential.scheme.sdJwtType,
            selectiveDisclosureAlgorithm = credential.sdAlgorithm.toIanaName(),
            confirmationClaim = cnf,
            statusElement = statusListAgent?.provideStatusReference(credential, issuanceDate)
        )
        val vcSdJwtObject = joseCompliantSerializer.encodeToJsonElement(vcSdJwt).jsonObject
        val entireObject = buildJsonObject {
            sdJwt.forEach {
                put(it.key, it.value)
            }
            vcSdJwtObject.forEach {
                put(it.key, it.value)
            }
        }
        val jws = signIssuedSdJwt(
            JwsContentTypeConstants.SD_JWT,
            entireObject,
            JsonObject.serializer(),
            credential.modifyHeader,
        ).getOrElse {
            throw IllegalStateException("Could not sign SD-JWT", it)
        }
        val sdJwtSigned = SdJwtSigned.issued(jws.raw, disclosures.toList())
        return Issuer.IssuedCredential.VcSdJwt(
            sdJwtVc = vcSdJwt,
            signedSdJwtVc = sdJwtSigned,
            scheme = credential.scheme,
            subjectPublicKey = credential.subjectPublicKey,
            userInfo = credential.userInfo,
        ).also {
            issuerCredentialStore.onCredentialIssued(it)
        }
    }

    private fun VerifiableCredential.toJws() = VerifiableCredentialJws(
        vc = this,
        subject = credentialSubject.extractId(),
        notBefore = issuanceDate,
        issuer = issuer,
        expiration = expirationDate,
        jwtId = id
    )
}

/** Fails if the credential is bound to a holder key, or is not, against the [HolderKeyBinding] of its scheme. */
private fun CredentialToBeIssued.requireHolderKeyBindingOfScheme() = when (scheme.holderKeyBinding) {
    HolderKeyBinding.REQUIRED -> require(subjectPublicKey != null) { "The credential has to be bound to a holder key" }
    HolderKeyBinding.OPTIONAL -> Unit
    HolderKeyBinding.NONE -> require(subjectPublicKey == null) { "The credential must not be bound to a holder key" }
}

/** Identifies the credential without logging its claims or the holder's key. */
private fun CredentialToBeIssued.logSummary() = when (this) {
    is CredentialToBeIssued.Iso -> "doctype=${scheme.isoDocType}"
    is CredentialToBeIssued.VcJwt -> "type=${scheme.vcType}"
    is CredentialToBeIssued.VcSd -> "vct=${scheme.sdJwtType}"
} + ", expiration=$expiration"

private fun Clock.backdatedBy(offset: Duration): Clock = object : Clock {
    override fun now(): Instant = this@backdatedBy.now() - offset.absoluteValue
}
