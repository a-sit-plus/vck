package at.asitplus.wallet.lib.cbor

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.iso.CoseHeaderLegacy
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseIdentifier
import at.asitplus.signum.indispensable.cosef.CoseKey
import at.asitplus.signum.indispensable.cosef.CoseKeyParams
import at.asitplus.signum.indispensable.cosef.CoseMac0
import at.asitplus.signum.indispensable.cosef.CoseMacCreator
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.cosef.CoseSigner
import at.asitplus.signum.indispensable.cosef.coseKey
import at.asitplus.signum.indispensable.cosef.toCoseAlgorithm
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.TrustedCertificates
import at.asitplus.wallet.lib.agent.VerifyMac
import at.asitplus.wallet.lib.agent.VerifyMacFun
import at.asitplus.wallet.lib.agent.VerifySignature
import at.asitplus.wallet.lib.agent.VerifySignatureFun
import at.asitplus.wallet.lib.agent.requireTrustedSigningCertificate
import io.github.aakira.napier.Napier
import kotlinx.serialization.KSerializer
import kotlin.jvm.JvmOverloads

/** How to identify the key material in a [CoseHeaderLegacy] */
fun interface CoseHeaderIdentifierFun<T> {
    suspend operator fun invoke(
        it: CoseHeaderLegacy,
        keyMaterial: T,
    ): CoseHeaderLegacy
}

/** How to extract the algorithm from [KeyMaterial] */
fun interface CoseHeaderAlgorithmExtractor {
    suspend operator fun invoke(
        keyMaterial: KeyMaterial,
    ): CoseAlgorithm
}

/**
 * Workaround for other implementations not supporting fully specified algorithms from
 * [RFC 9864](https://datatracker.ietf.org/doc/html/rfc9864), so we'll be using the non-fully specified ones.
 *
 * Verifiers that list the fully-specified ones still accept these: by OpenID4VP 1.0, Appendix B.2.2, ESP256 in
 * `deviceauth_alg_values` or `issuerauth_alg_values` accepts ES256 with a P-256 key, see
 * [at.asitplus.wallet.lib.validation.acceptsCose]. Algorithms without a polymorphic equivalent, e.g. ML-DSA, are
 * fully-specified anyway and kept as they are.
 */
object LegacyCoseHeaderAlgorithmExtractor : CoseHeaderAlgorithmExtractor {
    override suspend fun invoke(keyMaterial: KeyMaterial): CoseAlgorithm =
        keyMaterial.signatureAlgorithm.toCoseAlgorithm().notFullySpecified()

    private fun CoseAlgorithm.Signature.notFullySpecified() = when (this) {
        CoseAlgorithm.Signature.ESP256 -> CoseAlgorithm.Signature.ES256
        CoseAlgorithm.Signature.ESP384 -> CoseAlgorithm.Signature.ES384
        CoseAlgorithm.Signature.ESP512 -> CoseAlgorithm.Signature.ES512
        else -> this
    }
}

/**
 * Extract the algorithm from [KeyMaterial] directly, using fully specified algorithms when applicable,
 * see [RFC 9864](https://datatracker.ietf.org/doc/html/rfc9864). */
object FullySpecifiedCoseHeaderAlgorithmExtractor : CoseHeaderAlgorithmExtractor {
    override suspend fun invoke(keyMaterial: KeyMaterial): CoseAlgorithm =
        keyMaterial.signatureAlgorithm.toCoseAlgorithm()

}

/** Don't identify [KeyMaterial] in [CoseHeaderLegacy]. */
class CoseHeaderNone<T> : CoseHeaderIdentifierFun<T> {
    override suspend fun invoke(
        it: CoseHeaderLegacy,
        keyMaterial: T,
    ): CoseHeaderLegacy = it
}

/** Identify [KeyMaterial] with it's [KeyMaterial.identifier] in [CoseHeaderLegacy.keyId]. */
class CoseHeaderKeyIdForKeyMaterial : CoseHeaderIdentifierFun<KeyMaterial> {
    override suspend operator fun invoke(
        it: CoseHeaderLegacy,
        keyMaterial: KeyMaterial,
    ): CoseHeaderLegacy = it.copy(keyId = keyMaterial.identifier.encodeToByteArray())
}

/** Identify [CoseKey] with its key identifier in [CoseHeaderLegacy.keyId]. */
class CoseHeaderKeyIdForCoseKey : CoseHeaderIdentifierFun<CoseKey> {
    override suspend operator fun invoke(
        it: CoseHeaderLegacy,
        keyMaterial: CoseKey,
    ): CoseHeaderLegacy = it.copy(keyId = keyMaterial.keyId)
}

/** Identify [KeyMaterial] with it's [KeyMaterial.getCertificate] in [CoseHeaderLegacy.certificateChain]. */
class CoseHeaderCertificate : CoseHeaderIdentifierFun<KeyMaterial> {
    override suspend operator fun invoke(
        it: CoseHeaderLegacy,
        keyMaterial: KeyMaterial,
    ) = it.copy(certificateChain = keyMaterial.getCertificate()?.let { listOf(it.asn1.toDer()) })
}

/**
 * Creates a `COSE_Sign1`. Parameters of [header] whose label is in [unprotectedLabels] go into the unprotected bucket,
 * all others into the protected one.
 */
fun interface SignCoseFun<P> {
    suspend operator fun invoke(
        header: CoseHeaderLegacy?,
        unprotectedLabels: Set<CoseIdentifier>,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseSign1<CoseHeaderLegacy, P>>
}

/**
 * Signs a COSE payload with [KeyMaterial] while applying header modifiers.
 * Use when creating COSE signatures for credentials or device responses.
 *
 * Parameters set by [protectedHeaderModifier] go into the protected bucket, those set by [unprotectedHeaderModifier]
 * into the unprotected one. The algorithm is always protected.
 */
class SignCose<P : Any> @JvmOverloads constructor(
    val keyMaterial: KeyMaterial,
    val protectedHeaderModifier: CoseHeaderIdentifierFun<KeyMaterial>? = null,
    val unprotectedHeaderModifier: CoseHeaderIdentifierFun<KeyMaterial>? = null,
    val algorithmExtractor: CoseHeaderAlgorithmExtractor = LegacyCoseHeaderAlgorithmExtractor,
) : SignCoseFun<P> {
    override suspend operator fun invoke(
        header: CoseHeaderLegacy?,
        unprotectedLabels: Set<CoseIdentifier>,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseSign1<CoseHeaderLegacy, P>> = catching {
        val (fullHeader, labels) = header.prepare(
            algorithm = algorithmExtractor(keyMaterial),
            unprotectedLabels = unprotectedLabels,
            keyMaterial = keyMaterial,
            protectedHeaderModifier = protectedHeaderModifier,
            unprotectedHeaderModifier = unprotectedHeaderModifier,
        )
        CoseSigner(keyMaterial).sign1(
            header = fullHeader,
            payload = payload,
            payloadSerializer = serializer,
            headerSerializer = CoseHeaderLegacy.serializer(),
            unprotectedLabels = labels,
        )
    }
}

/**
 * Creates a `COSE_Mac0`. Parameters of [header] whose label is in [unprotectedLabels] go into the unprotected bucket,
 * all others into the protected one.
 */
fun interface MacCoseFun<P> {
    suspend operator fun invoke(
        header: CoseHeaderLegacy?,
        unprotectedLabels: Set<CoseIdentifier>,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseMac0<CoseHeaderLegacy, P>>
}

/**
 * Creates a COSE MAC for a payload using a symmetric [CoseKey].
 * Use when integrity protection (without signatures) is required.
 */
class MacCose<P : Any> @JvmOverloads constructor(
    val keyMaterial: CoseKey,
    val protectedHeaderModifier: CoseHeaderIdentifierFun<CoseKey>? = null,
    val unprotectedHeaderModifier: CoseHeaderIdentifierFun<CoseKey>? = null,
) : MacCoseFun<P> {
    override suspend fun invoke(
        header: CoseHeaderLegacy?,
        unprotectedLabels: Set<CoseIdentifier>,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseMac0<CoseHeaderLegacy, P>> = catching {
        keyMaterial.macCreator().macCose(
            header, unprotectedLabels, payload, serializer, protectedHeaderModifier, unprotectedHeaderModifier,
            keyMaterial, detached = false
        )
    }
}

/**
 * Creates a `COSE_Sign1` with a detached payload. Parameters of [header] whose label is in [unprotectedLabels] go
 * into the unprotected bucket, all others into the protected one.
 */
fun interface SignCoseDetachedFun<P> {
    suspend operator fun invoke(
        header: CoseHeaderLegacy?,
        unprotectedLabels: Set<CoseIdentifier>,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseSign1<CoseHeaderLegacy, P>>
}

/**
 * Create a [CoseSign1] with detached payload, applying [CoseHeaderIdentifierFun]s like [SignCose].
 */
class SignCoseDetached<P : Any> @JvmOverloads constructor(
    val keyMaterial: KeyMaterial,
    val protectedHeaderModifier: CoseHeaderIdentifierFun<KeyMaterial>? = null,
    val unprotectedHeaderModifier: CoseHeaderIdentifierFun<KeyMaterial>? = null,
    val algorithmExtractor: CoseHeaderAlgorithmExtractor = LegacyCoseHeaderAlgorithmExtractor,
) : SignCoseDetachedFun<P> {
    override suspend operator fun invoke(
        header: CoseHeaderLegacy?,
        unprotectedLabels: Set<CoseIdentifier>,
        payload: P,
        serializer: KSerializer<P>,
    ) = catching {
        val (fullHeader, labels) = header.prepare(
            algorithm = algorithmExtractor(keyMaterial),
            unprotectedLabels = unprotectedLabels,
            keyMaterial = keyMaterial,
            protectedHeaderModifier = protectedHeaderModifier,
            unprotectedHeaderModifier = unprotectedHeaderModifier,
        )
        CoseSigner(keyMaterial).sign1(
            header = fullHeader,
            payload = payload,
            payloadSerializer = serializer,
            headerSerializer = CoseHeaderLegacy.serializer(),
            unprotectedLabels = labels,
            detached = true,
        )
    }
}

/**
 * Creates a `COSE_Mac0` with a detached payload. Parameters of [header] whose label is in [unprotectedLabels] go
 * into the unprotected bucket, all others into the protected one.
 */
fun interface MacCoseDetachedFun<P> {
    suspend operator fun invoke(
        header: CoseHeaderLegacy?,
        unprotectedLabels: Set<CoseIdentifier>,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseMac0<CoseHeaderLegacy, P>>
}

/**
 * Creates a COSE MAC with a detached payload using a symmetric [CoseKey].
 * Use when the payload is transmitted separately from the MAC object.
 */
class MacCoseDetached<P : Any> @JvmOverloads constructor(
    val keyMaterial: CoseKey,
    val protectedHeaderModifier: CoseHeaderIdentifierFun<CoseKey>? = null,
    val unprotectedHeaderModifier: CoseHeaderIdentifierFun<CoseKey>? = null,
) : MacCoseDetachedFun<P> {
    override suspend fun invoke(
        header: CoseHeaderLegacy?,
        unprotectedLabels: Set<CoseIdentifier>,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseMac0<CoseHeaderLegacy, P>> = catching {
        keyMaterial.macCreator().macCose(
            header, unprotectedLabels, payload, serializer, protectedHeaderModifier, unprotectedHeaderModifier,
            keyMaterial, detached = true
        )
    }
}

private fun CoseKey.macCreator(): CoseMacCreator {
    val algorithm = algorithm as? CoseAlgorithm.MAC
        ?: throw IllegalArgumentException("No MAC algorithm in COSE key: $algorithm")
    val key = (keyParams as? CoseKeyParams.SymmKeyParams)?.k
        ?: throw IllegalArgumentException("No symmetric COSE key")
    return CoseMacCreator(algorithm, key, keyId)
}

private suspend fun <P> CoseMacCreator.macCose(
    header: CoseHeaderLegacy?,
    unprotectedLabels: Set<CoseIdentifier>,
    payload: P,
    serializer: KSerializer<P>,
    protectedHeaderModifier: CoseHeaderIdentifierFun<CoseKey>?,
    unprotectedHeaderModifier: CoseHeaderIdentifierFun<CoseKey>?,
    keyMaterial: CoseKey,
    detached: Boolean,
): CoseMac0<CoseHeaderLegacy, P> {
    val (fullHeader, labels) = header.prepare(
        algorithm = algorithm,
        unprotectedLabels = unprotectedLabels,
        keyMaterial = keyMaterial,
        protectedHeaderModifier = protectedHeaderModifier,
        unprotectedHeaderModifier = unprotectedHeaderModifier,
    )
    return mac0(
        header = fullHeader,
        payload = payload,
        payloadSerializer = serializer,
        headerSerializer = CoseHeaderLegacy.serializer(),
        unprotectedLabels = labels,
        detached = detached,
    )
}

/**
 * Sets [algorithm] (always protected), then applies [protectedHeaderModifier] and [unprotectedHeaderModifier].
 *
 * @return the header, and the labels of the unprotected bucket: [unprotectedLabels] without those set by
 * [protectedHeaderModifier], plus those set by [unprotectedHeaderModifier]
 */
private suspend fun <T> CoseHeaderLegacy?.prepare(
    algorithm: CoseAlgorithm,
    unprotectedLabels: Set<CoseIdentifier>,
    keyMaterial: T,
    protectedHeaderModifier: CoseHeaderIdentifierFun<T>?,
    unprotectedHeaderModifier: CoseHeaderIdentifierFun<T>?,
): Pair<CoseHeaderLegacy, Set<CoseIdentifier>> {
    require(CoseHeaderLegacy.LABEL_ALGORITHM !in unprotectedLabels) { "The algorithm must be protected" }
    val withAlgorithm = (this ?: CoseHeaderLegacy()).copy(algorithm = algorithm)
    val withProtected = protectedHeaderModifier?.invoke(withAlgorithm, keyMaterial) ?: withAlgorithm
    val withUnprotected = unprotectedHeaderModifier?.invoke(withProtected, keyMaterial) ?: withProtected
    val protectedByModifier = withProtected.labelsDifferentFrom(withAlgorithm)
    val unprotectedByModifier = withUnprotected.labelsDifferentFrom(withProtected)
    require(CoseHeaderLegacy.LABEL_ALGORITHM !in unprotectedByModifier) { "The algorithm must be protected" }
    return withUnprotected to (unprotectedLabels - protectedByModifier + unprotectedByModifier)
}

/** Labels of the parameters whose values differ between this header and [other]. */
private fun CoseHeaderLegacy.labelsDifferentFrom(other: CoseHeaderLegacy): Set<CoseIdentifier> = buildSet {
    fun label(value: Long) = CoseIdentifier.Numeric(value.toInt())
    if (algorithm != other.algorithm) add(label(CoseHeader.Labels.ALGORITHM))
    if (crit != other.crit) add(label(CoseHeader.Labels.CRIT))
    if (contentType != other.contentType) add(label(CoseHeader.Labels.CONTENT_TYPE))
    if (!keyId.contentEquals(other.keyId)) add(label(CoseHeader.Labels.KEY_ID))
    if (!iv.contentEquals(other.iv)) add(label(CoseHeader.Labels.IV))
    if (!partialIv.contentEquals(other.partialIv)) add(label(CoseHeader.Labels.PARTIAL_IV))
    val chain = certificateChain
    val otherChain = other.certificateChain
    if ((chain == null) != (otherChain == null) || (chain != null && otherChain != null &&
                (chain.size != otherChain.size || chain.zip(otherChain).any { (a, b) -> !a.contentEquals(b) }))
    ) add(label(CoseHeader.Labels.CERTIFICATE_CHAIN))
    if (type != other.type) add(label(CoseHeader.Labels.TYPE))
}

fun interface VerifyCoseSignatureFun<P> {
    suspend operator fun invoke(
        coseSigned: CoseSign1<CoseHeader, P>,
        externalAad: ByteArray,
        detachedPayload: ByteArray?,
    ): KmmResult<SignatureVerifier.Success>
}

/**
 * Verifies COSE signatures against the key material asserted by the [CoseSign1] itself, i.e. its headers
 * (see [CoseHeader.keyId], [CoseHeader.certificateChain]).
 *
 * This makes **no trust decision**: it only establishes that the object is signed by whoever it claims signed
 * it. Where the signer needs to be an entity from a trust list, use [VerifyCoseSignatureTrusted] instead.
 */
class VerifyCoseSignature<P : Any> @JvmOverloads constructor(
    val verifyCoseSignature: VerifyCoseSignatureWithKeyFun<P> = VerifyCoseSignatureWithKey<P>(),
) : VerifyCoseSignatureFun<P> {

    override suspend operator fun invoke(
        coseSigned: CoseSign1<CoseHeader, P>,
        externalAad: ByteArray,
        detachedPayload: ByteArray?,
    ) = catching {
        coseSigned.loadPublicKeys().firstNotNullOf { coseKey ->
            verifyCoseSignature(coseSigned, coseKey, externalAad, detachedPayload).getOrThrow()
        }
    }

    suspend fun CoseSign1<CoseHeader, *>.loadPublicKeys(): Set<CoseKey> =
        header.publicKey?.let { setOf(it) } ?: setOf()
}

/**
 * Verifies COSE signatures against a fixed set of trusted keys, e.g. entries of a trust list, supplied by
 * [trustedKeys].
 *
 * Those keys are the *only* accepted signers: key material asserted by the [CoseSign1] itself
 * (see [CoseHeader.keyId], [CoseHeader.certificateChain]) never supplies a verification key. If the headers do
 * assert a key, it must be contained in [trustedKeys], otherwise verification fails.
 *
 * Note that this does not build a certificate path to a trust anchor, it compares public keys.
 */
class VerifyCoseSignatureTrusted<P : Any> @JvmOverloads constructor(
    val verifyCoseSignature: VerifyCoseSignatureWithKeyFun<P> = VerifyCoseSignatureWithKey<P>(),
    val trustedKeys: PublicCoseKeyLookup,
) : VerifyCoseSignatureFun<P> {
    override suspend operator fun invoke(
        coseSigned: CoseSign1<CoseHeader, P>,
        externalAad: ByteArray,
        detachedPayload: ByteArray?,
    ) = catching {
        val trusted = trustedKeys(coseSigned) ?: setOf()
        require(trusted.isNotEmpty()) { "No trusted keys" }
        // If the object names its signer, that signer has to be trusted, we don't fall back to the other entries
        val headerKey = coseSigned.header.publicKey
        val candidates = headerKey?.let { key ->
            // Compare the actual public key, as `alg` or `kid` may differ between header and trust list entry
            val trustedPublicKeys = trusted.mapNotNull { it.toPublicKeyOrNull() }
            require(key.toPublicKeyOrNull() in trustedPublicKeys) {
                "Signer asserted in COSE header is not trusted"
            }
            setOf(key)
        } ?: trusted
        candidates.firstNotNullOf { coseKey ->
            verifyCoseSignature(coseSigned, coseKey, externalAad, detachedPayload).getOrNull()
        }
    }
}

/**
 * Verifies COSE signatures against a fixed list of certificates of trusted issuers, supplied by [trustedIssuers],
 * e.g. extracted from an ETSI trust list.
 *
 * The certificate transported in [CoseHeader.certificateChain] has to be signed by one of those certificates,
 * see [requireTrustedSigningCertificate] for the exact rules. A [CoseHeader.keyId] is ignored, a [CoseSign1]
 * without a certificate chain can never be verified by this.
 *
 * Use this to verify the `issuerAuth` of an mdoc, i.e. the [at.asitplus.iso.MobileSecurityObject] signed by the
 * issuer.
 */
class VerifyCoseSignatureTrustedCertificate<P : Any> @JvmOverloads constructor(
    val verifyCoseSignature: VerifyCoseSignatureWithKeyFun<P> = VerifyCoseSignatureWithKey<P>(),
    val trustedIssuers: TrustedCertificates,
) : VerifyCoseSignatureFun<P> {
    override suspend operator fun invoke(
        coseSigned: CoseSign1<CoseHeader, P>,
        externalAad: ByteArray,
        detachedPayload: ByteArray?,
    ) = catching {
        val signingCertificate = coseSigned.certificateChain()
            .requireTrustedSigningCertificate(trustedIssuers)
        val issuerKey = signingCertificate.publicKey.coseKey
        verifyCoseSignature(coseSigned, issuerKey, externalAad, detachedPayload).getOrThrow()
    }

    /** Certificates are transported DER-encoded in COSE headers, in contrast to JWS headers. */
    private fun CoseSign1<CoseHeader, *>.certificateChain(): CertificateChain? =
        header.certificateChain?.map {
            catching { Certificate.fromAsn1(it) }.getOrElse { throwable ->
                throw IllegalArgumentException("Could not parse certificate from COSE header", throwable)
            }
        }
}

fun interface VerifyCoseSignatureWithKeyFun<P> {
    suspend operator fun invoke(
        coseSigned: CoseSign1<CoseHeader, P>,
        signer: CoseKey,
        externalAad: ByteArray,
        detachedPayload: ByteArray?,
    ): KmmResult<SignatureVerifier.Success>
}

/**
 * Verifies a COSE signature using a provided [CoseKey].
 * Use when the signer key is known or resolved out of band.
 *
 * Rejects a message whose algorithm is not in the protected bucket.
 */
class VerifyCoseSignatureWithKey<P : Any> @JvmOverloads constructor(
    val verifySignature: VerifySignatureFun = VerifySignature(),
) : VerifyCoseSignatureWithKeyFun<P> {
    override suspend operator fun invoke(
        coseSigned: CoseSign1<CoseHeader, P>,
        signer: CoseKey,
        externalAad: ByteArray,
        detachedPayload: ByteArray?,
    ) = catching {
        require(CoseHeaderLegacy.LABEL_ALGORITHM !in coseSigned.unprotectedLabels) { "Algorithm not protected" }
        val signatureInput = coseSigned.signatureInput(externalAad, detachedPayload)
        val algorithm = coseSigned.header.algorithm
            ?: throw IllegalArgumentException("Algorithm not specified")
        require(algorithm is CoseAlgorithm.Signature) { "CoseAlgorithm not supported: $algorithm" }
        val publicKey = catching { signer.toPublicKey() }.getOrElse {
            throw IllegalArgumentException("Signer not convertible", it)
        }
        verifySignature(
            signatureInput,
            coseSigned.signature,
            algorithm.algorithm,
            publicKey
        ).getOrThrow()
    }
}

fun interface VerifyCoseMacWithKeyFun<P> {
    suspend operator fun invoke(
        coseMac: CoseMac0<CoseHeader, P>,
        coseKey: CoseKey,
        externalAad: ByteArray,
        detachedPayload: ByteArray?,
    ): KmmResult<VerifyMacFun.Success>
}

/**
 * Verifies a COSE MAC using a provided symmetric [CoseKey].
 * Use when validating integrity-protected COSE MAC objects.
 *
 * Rejects a message whose algorithm is not in the protected bucket.
 */
class VerifyCoseMacWithKey<P : Any> @JvmOverloads constructor(
    val verifyMac: VerifyMacFun = VerifyMac(),
) : VerifyCoseMacWithKeyFun<P> {
    override suspend fun invoke(
        coseMac: CoseMac0<CoseHeader, P>,
        coseKey: CoseKey,
        externalAad: ByteArray,
        detachedPayload: ByteArray?
    ) = catching {
        require(CoseHeaderLegacy.LABEL_ALGORITHM !in coseMac.unprotectedLabels) { "Algorithm not protected" }
        val macInput = coseMac.macInput(externalAad, detachedPayload)
        val algorithm = coseMac.header.algorithm
            ?: throw IllegalArgumentException("Algorithm not specified")
        require(algorithm is CoseAlgorithm.MAC) { "CoseAlgorithm not supported: ${algorithm}" }
        val key = (coseKey.keyParams as CoseKeyParams.SymmKeyParams).k
        verifyMac(
            macInput,
            coseMac.tag,
            algorithm.algorithm,
            key
        ).getOrThrow()
    }

}

/**
 * Supplies public COSE keys for signature verification when they are not embedded in headers.
 * Use to integrate trust stores or out-of-band key distribution.
 */
fun interface PublicCoseKeyLookup {
    suspend operator fun invoke(
        coseSigned: CoseSign1<CoseHeader, *>,
    ): Set<CoseKey>?
}

/**
 * Tries to compute a public key in order from [CoseHeader.keyId] (as a `did:key`) or
 * [CoseHeader.certificateChain], and takes the first success or null.
 */
val CoseHeader.publicKey: CoseKey?
    get() = keyId?.let { catchingUnwrapped { CoseKey.fromDid(it.decodeToString()) }.getOrNull() }
        ?: certificateChain?.firstOrNull()?.let {
            catchingUnwrapped { Certificate.fromAsn1(it).publicKey.coseKey }.getOrNull()
        }

private fun CoseKey.toPublicKeyOrNull(): PublicKey? = catchingUnwrapped { toPublicKey() }.getOrNull()
