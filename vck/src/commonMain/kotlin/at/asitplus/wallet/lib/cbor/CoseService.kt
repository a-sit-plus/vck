package at.asitplus.wallet.lib.cbor

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseContentType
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

/**
 * How a COSE header references the key material: the identifier returns the [CoseKeyReference] that the
 * [CoseHeaderFactory] of the message puts into its header.
 */
fun interface CoseHeaderIdentifierFun<T> {
    suspend operator fun invoke(keyMaterial: T): CoseKeyReference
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

/** Don't reference the key material in the COSE header. */
class CoseHeaderNone<T> : CoseHeaderIdentifierFun<T> {
    override suspend fun invoke(keyMaterial: T): CoseKeyReference = CoseKeyReference.None
}

/** References [KeyMaterial] by its [KeyMaterial.identifier] in `kid`. */
class CoseHeaderKeyIdForKeyMaterial : CoseHeaderIdentifierFun<KeyMaterial> {
    override suspend operator fun invoke(keyMaterial: KeyMaterial) =
        CoseKeyReference(keyId = keyMaterial.identifier.encodeToByteArray())
}

/** References a [CoseKey] by its key identifier in `kid`, if it has one. */
class CoseHeaderKeyIdForCoseKey : CoseHeaderIdentifierFun<CoseKey> {
    override suspend operator fun invoke(keyMaterial: CoseKey) = CoseKeyReference(keyId = keyMaterial.keyId)
}

/** References [KeyMaterial] by its certificate ([KeyMaterial.getCertificate]) in `x5chain`, if it has one. */
class CoseHeaderCertificate : CoseHeaderIdentifierFun<KeyMaterial> {
    override suspend operator fun invoke(keyMaterial: KeyMaterial) =
        CoseKeyReference(certificateChain = keyMaterial.getCertificate()?.let { listOf(it.asn1.toDer()) })
}

/** Creates a `COSE_Sign1` with a header [H] of type [type], whose algorithm and key reference the signer sets. */
fun interface SignCoseFun<H : CoseHeader, P> {
    suspend operator fun invoke(
        type: CoseContentType?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseSign1<H, P>>
}

/**
 * Signs a COSE payload with [KeyMaterial], in a header that [headerFactory] creates.
 * Use when creating COSE signatures for credentials or device responses.
 *
 * The algorithm is protected, as is the key reference of [protectedHeaderIdentifier]; the key reference of
 * [unprotectedHeaderIdentifier] goes into the unprotected bucket.
 */
class SignCose<H : CoseHeader, P : Any> @JvmOverloads constructor(
    val keyMaterial: KeyMaterial,
    val headerFactory: CoseHeaderFactory<H>,
    val protectedHeaderIdentifier: CoseHeaderIdentifierFun<KeyMaterial>? = null,
    val unprotectedHeaderIdentifier: CoseHeaderIdentifierFun<KeyMaterial>? = null,
    val algorithmExtractor: CoseHeaderAlgorithmExtractor = LegacyCoseHeaderAlgorithmExtractor,
) : SignCoseFun<H, P> {
    override suspend operator fun invoke(
        type: CoseContentType?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseSign1<H, P>> = catching {
        val (header, unprotectedLabels) = headerFactory.header(
            algorithm = algorithmExtractor(keyMaterial),
            type = type,
            keyMaterial = keyMaterial,
            protectedHeaderIdentifier = protectedHeaderIdentifier,
            unprotectedHeaderIdentifier = unprotectedHeaderIdentifier,
        )
        CoseSigner(keyMaterial).sign1(
            header = header,
            payload = payload,
            payloadSerializer = serializer,
            headerSerializer = headerFactory.headerSerializer,
            unprotectedLabels = unprotectedLabels,
        )
    }
}

/** Creates a `COSE_Mac0` with a header [H] of type [type], whose algorithm and key reference the creator sets. */
fun interface MacCoseFun<H : CoseHeader, P> {
    suspend operator fun invoke(
        type: CoseContentType?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseMac0<H, P>>
}

/**
 * Creates a COSE MAC for a payload using a symmetric [CoseKey], in a header that [headerFactory] creates.
 * Use when integrity protection (without signatures) is required.
 */
class MacCose<H : CoseHeader, P : Any> @JvmOverloads constructor(
    val keyMaterial: CoseKey,
    val headerFactory: CoseHeaderFactory<H>,
    val protectedHeaderIdentifier: CoseHeaderIdentifierFun<CoseKey>? = null,
    val unprotectedHeaderIdentifier: CoseHeaderIdentifierFun<CoseKey>? = null,
) : MacCoseFun<H, P> {
    override suspend fun invoke(
        type: CoseContentType?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseMac0<H, P>> = catching {
        keyMaterial.macCreator().macCose(
            headerFactory, type, payload, serializer, protectedHeaderIdentifier, unprotectedHeaderIdentifier,
            keyMaterial, detached = false
        )
    }
}

/**
 * Creates a `COSE_Sign1` with a detached payload, with a header [H] of type [type], whose algorithm and key reference
 * the signer sets.
 */
fun interface SignCoseDetachedFun<H : CoseHeader, P> {
    suspend operator fun invoke(
        type: CoseContentType?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseSign1<H, P>>
}

/**
 * Create a [CoseSign1] with detached payload, in a header that [headerFactory] creates, like [SignCose].
 */
class SignCoseDetached<H : CoseHeader, P : Any> @JvmOverloads constructor(
    val keyMaterial: KeyMaterial,
    val headerFactory: CoseHeaderFactory<H>,
    val protectedHeaderIdentifier: CoseHeaderIdentifierFun<KeyMaterial>? = null,
    val unprotectedHeaderIdentifier: CoseHeaderIdentifierFun<KeyMaterial>? = null,
    val algorithmExtractor: CoseHeaderAlgorithmExtractor = LegacyCoseHeaderAlgorithmExtractor,
) : SignCoseDetachedFun<H, P> {
    override suspend operator fun invoke(
        type: CoseContentType?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseSign1<H, P>> = catching {
        val (header, unprotectedLabels) = headerFactory.header(
            algorithm = algorithmExtractor(keyMaterial),
            type = type,
            keyMaterial = keyMaterial,
            protectedHeaderIdentifier = protectedHeaderIdentifier,
            unprotectedHeaderIdentifier = unprotectedHeaderIdentifier,
        )
        CoseSigner(keyMaterial).sign1(
            header = header,
            payload = payload,
            payloadSerializer = serializer,
            headerSerializer = headerFactory.headerSerializer,
            unprotectedLabels = unprotectedLabels,
            detached = true,
        )
    }
}

/**
 * Creates a `COSE_Mac0` with a detached payload, with a header [H] of type [type], whose algorithm and key reference
 * the creator sets.
 */
fun interface MacCoseDetachedFun<H : CoseHeader, P> {
    suspend operator fun invoke(
        type: CoseContentType?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseMac0<H, P>>
}

/**
 * Creates a COSE MAC with a detached payload using a symmetric [CoseKey], in a header that [headerFactory] creates.
 * Use when the payload is transmitted separately from the MAC object.
 */
class MacCoseDetached<H : CoseHeader, P : Any> @JvmOverloads constructor(
    val keyMaterial: CoseKey,
    val headerFactory: CoseHeaderFactory<H>,
    val protectedHeaderIdentifier: CoseHeaderIdentifierFun<CoseKey>? = null,
    val unprotectedHeaderIdentifier: CoseHeaderIdentifierFun<CoseKey>? = null,
) : MacCoseDetachedFun<H, P> {
    override suspend fun invoke(
        type: CoseContentType?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<CoseMac0<H, P>> = catching {
        keyMaterial.macCreator().macCose(
            headerFactory, type, payload, serializer, protectedHeaderIdentifier, unprotectedHeaderIdentifier,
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

private suspend fun <H : CoseHeader, P> CoseMacCreator.macCose(
    headerFactory: CoseHeaderFactory<H>,
    type: CoseContentType?,
    payload: P,
    serializer: KSerializer<P>,
    protectedHeaderIdentifier: CoseHeaderIdentifierFun<CoseKey>?,
    unprotectedHeaderIdentifier: CoseHeaderIdentifierFun<CoseKey>?,
    keyMaterial: CoseKey,
    detached: Boolean,
): CoseMac0<H, P> {
    val (header, unprotectedLabels) = headerFactory.header(
        algorithm = algorithm,
        type = type,
        keyMaterial = keyMaterial,
        protectedHeaderIdentifier = protectedHeaderIdentifier,
        unprotectedHeaderIdentifier = unprotectedHeaderIdentifier,
    )
    return mac0(
        header = header,
        payload = payload,
        payloadSerializer = serializer,
        headerSerializer = headerFactory.headerSerializer,
        unprotectedLabels = unprotectedLabels,
        detached = detached,
    )
}

/**
 * Creates the header with [algorithm] and [type], referencing the key by what [protectedHeaderIdentifier] and
 * [unprotectedHeaderIdentifier] return.
 *
 * @return the header, and the labels of the unprotected bucket: those of the parameters [unprotectedHeaderIdentifier]
 * sets
 * @throws IllegalArgumentException if both identifiers set the same parameter
 */
private suspend fun <H : CoseHeader, T> CoseHeaderFactory<H>.header(
    algorithm: CoseAlgorithm,
    type: CoseContentType?,
    keyMaterial: T,
    protectedHeaderIdentifier: CoseHeaderIdentifierFun<T>?,
    unprotectedHeaderIdentifier: CoseHeaderIdentifierFun<T>?,
): Pair<H, Set<CoseIdentifier>> {
    val protectedKey = protectedHeaderIdentifier?.invoke(keyMaterial) ?: CoseKeyReference.None
    val unprotectedKey = unprotectedHeaderIdentifier?.invoke(keyMaterial) ?: CoseKeyReference.None
    require(protectedKey.keyId == null || unprotectedKey.keyId == null) { "kid is set by both identifiers" }
    require(protectedKey.certificateChain == null || unprotectedKey.certificateChain == null) {
        "x5chain is set by both identifiers"
    }
    val key = CoseKeyReference(
        keyId = protectedKey.keyId ?: unprotectedKey.keyId,
        certificateChain = protectedKey.certificateChain ?: unprotectedKey.certificateChain,
    )
    val unprotectedLabels = buildSet {
        if (unprotectedKey.keyId != null) add(CoseHeaderLabels.KEY_ID)
        if (unprotectedKey.certificateChain != null) add(CoseHeaderLabels.CERTIFICATE_CHAIN)
    }
    return create(algorithm, type, key) to unprotectedLabels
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
        require(CoseHeaderLabels.ALGORITHM !in coseSigned.unprotectedLabels) { "Algorithm not protected" }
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
        require(CoseHeaderLabels.ALGORITHM !in coseMac.unprotectedLabels) { "Algorithm not protected" }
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
