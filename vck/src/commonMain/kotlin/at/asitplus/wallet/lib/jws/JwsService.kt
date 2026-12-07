package at.asitplus.wallet.lib.jws

import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.KmmResult
import at.asitplus.awesn1.encoding.encodeTo4Bytes
import at.asitplus.catching
import at.asitplus.catchingUnwrapped
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.agree.KeyAgreementPrivateValue
import at.asitplus.signum.indispensable.agree.keyAgreement
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.digest.digest
import at.asitplus.signum.indispensable.io.Base64UrlStrict
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JsonWebKeySet
import at.asitplus.signum.indispensable.josef.JweAlgorithm
import at.asitplus.signum.indispensable.josef.JweDecrypted
import at.asitplus.signum.indispensable.josef.JweEncrypted
import at.asitplus.signum.indispensable.josef.JweEncryption
import at.asitplus.signum.indispensable.josef.JweHeader
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsExtensions.prependWith4BytesSize
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.josef.JwsSigner
import at.asitplus.signum.indispensable.josef.io.joseCompliantSerializer
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.josef.jsonWebKeyBytes
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.signum.indispensable.sign.ECDSASigner
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey
import at.asitplus.signum.indispensable.sign.SignatureVerifier
import at.asitplus.signum.indispensable.symmetric.SymmetricEncryptionAlgorithm
import at.asitplus.signum.indispensable.symmetric.SymmetricKey
import at.asitplus.signum.indispensable.symmetric.authTag
import at.asitplus.signum.indispensable.symmetric.hasDedicatedMac
import at.asitplus.signum.indispensable.symmetric.hasNonce
import at.asitplus.signum.indispensable.symmetric.isAuthenticated
import at.asitplus.signum.indispensable.symmetric.keyFrom
import at.asitplus.signum.indispensable.symmetric.nonce
import at.asitplus.signum.indispensable.symmetric.randomKey
import at.asitplus.signum.indispensable.symmetric.requiresNonce
import at.asitplus.signum.supreme.agree.Ephemeral
import at.asitplus.signum.supreme.symmetric.decrypt
import at.asitplus.signum.supreme.symmetric.encrypt
import at.asitplus.wallet.lib.agent.EphemeralEncryptionKeyService
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.agent.PublishedKeyMaterial
import at.asitplus.wallet.lib.agent.TrustedCertificates
import at.asitplus.wallet.lib.agent.VerifySignature
import at.asitplus.wallet.lib.agent.VerifySignatureFun
import at.asitplus.wallet.lib.agent.requireTrustedSigningCertificate
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonObject
import kotlin.io.encoding.Base64
import kotlin.jvm.JvmOverloads


/** Modify the header [H] before it is signed. */
fun interface JwsHeaderModifierFun<H : JwsHeader> {
    suspend operator fun invoke(it: H): H
}

/** How the header of a JWS references the [KeyMaterial] that signs it. */
fun interface JwsHeaderIdentifierFun {
    suspend operator fun invoke(keyMaterial: KeyMaterial): JwsKeyReference
}

/** References [KeyMaterial] with its [KeyMaterial.jsonWebKey] in [JwsHeader.jsonWebKey]. */
class JwsHeaderJwk : JwsHeaderIdentifierFun {
    override suspend operator fun invoke(keyMaterial: KeyMaterial) = JwsKeyReference.Jwk(keyMaterial.jsonWebKey)
}

/**
 * References [KeyMaterial] with its [KeyMaterial.getCertificate] in [JwsHeader.certificateChain] if it exists,
 * or [KeyMaterial.jsonWebKey] in [JwsHeader.jsonWebKey]. A [PublishedKeyMaterial] is referenced with its
 * [PublishedKeyMaterial.identifier] in [JwsHeader.keyId] and its [PublishedKeyMaterial.keySetUrl] in
 * [JwsHeader.jsonWebKeySetUrl].
 */
class JwsHeaderCertOrJwk : JwsHeaderIdentifierFun {
    override suspend operator fun invoke(keyMaterial: KeyMaterial) = when (keyMaterial) {
        is PublishedKeyMaterial -> JwsKeyReference.KeyId(keyMaterial.identifier, keyMaterial.keySetUrl)
        else -> keyMaterial.getCertificate()?.let { JwsKeyReference.X5c(listOf(it)) }
            ?: JwsKeyReference.Jwk(keyMaterial.jsonWebKey)
    }
}

/** Doesn't reference [KeyMaterial] at all in a [JwsHeader], used for SD-JWT KB-JWS. */
class JwsHeaderNone : JwsHeaderIdentifierFun {
    override suspend operator fun invoke(keyMaterial: KeyMaterial) = JwsKeyReference.None
}

/** Create a [JwsCompact] with the header [H], setting [JwsHeader.type] to the specified value */
fun interface SignJwtFun<H : JwsHeader, P : Any> {
    suspend operator fun invoke(
        type: String?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<JwsCompact<H, P>>
}

/**
 * Create a [JwsCompact] with the header [H], setting [JwsHeader.type] to the specified value, applying the header
 * modifier.
 */
fun interface SignJwtExtFun<H : JwsHeader, P : Any> {
    suspend operator fun invoke(
        type: String?,
        payload: P,
        serializer: KSerializer<P>,
        additionalHeaderModifier: JwsHeaderModifierFun<H>,
    ): KmmResult<JwsCompact<H, P>>
}

/**
 * Create a [JwsCompact] with the header [headerFactory] creates, setting [JwsHeader.type] to the specified value and
 * referencing the key as [headerIdentifier] does.
 */
class SignJwt<H : JwsHeader, P : Any>(
    val keyMaterial: KeyMaterial,
    val headerIdentifier: JwsHeaderIdentifierFun,
    val headerFactory: JwsHeaderFactory<H>,
) : SignJwtFun<H, P> {
    override suspend operator fun invoke(
        type: String?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<JwsCompact<H, P>> = catching {
        val header = keyMaterial.header(headerFactory, type, headerIdentifier)
        keyMaterial.signCompact(header, payload, serializer, headerFactory)
    }
}

/** [SignJwt] with a [JwsHeaderRfc7515], the header of every JWS that needs no extension member. */
fun <P : Any> SignJwt(
    keyMaterial: KeyMaterial,
    headerIdentifier: JwsHeaderIdentifierFun,
): SignJwt<JwsHeaderRfc7515, P> = SignJwt(keyMaterial, headerIdentifier, JwsHeaderRfc7515)

/**
 * Create a [JwsCompact] with the header [headerFactory] creates, setting [JwsHeader.type] to the specified value,
 * referencing the key as [headerIdentifier] does, and applying the additional header modifier.
 */
class SignJwtExt<H : JwsHeader, P : Any>(
    val keyMaterial: KeyMaterial,
    val headerIdentifier: JwsHeaderIdentifierFun,
    val headerFactory: JwsHeaderFactory<H>,
) : SignJwtExtFun<H, P> {
    override suspend operator fun invoke(
        type: String?,
        payload: P,
        serializer: KSerializer<P>,
        additionalHeaderModifier: JwsHeaderModifierFun<H>,
    ): KmmResult<JwsCompact<H, P>> = catching {
        val header = additionalHeaderModifier(keyMaterial.header(headerFactory, type, headerIdentifier))
        keyMaterial.signCompact(header, payload, serializer, headerFactory)
    }
}

private suspend fun <H : JwsHeader> KeyMaterial.header(
    headerFactory: JwsHeaderFactory<H>,
    type: String?,
    headerIdentifier: JwsHeaderIdentifierFun,
): H = headerFactory.create(signatureAlgorithm.toJwsAlgorithm(), type, headerIdentifier(this))

private suspend fun <H : JwsHeader, P> KeyMaterial.signCompact(
    header: H,
    payload: P,
    serializer: KSerializer<P>,
    headerFactory: JwsHeaderFactory<H>,
): JwsCompact<H, P> = JwsSigner(listOf(this))
    .signCompact(header, payload, serializer, headerFactory.headerSerializer)

/**
 * The JWE content encryption algorithms of RFC 7518, Section 5, all of which [EncryptJwe] and [DecryptJwe] support: the
 * default `supportedJweEncryptionAlgorithms` of VC-K's OpenID4VP holder and verifiers.
 */
val SUPPORTED_JWE_ENCRYPTION_ALGORITHMS: Set<JweEncryption> = setOf(
    JweEncryption.A128GCM,
    JweEncryption.A192GCM,
    JweEncryption.A256GCM,
    JweEncryption.A128CBC_HS256,
    JweEncryption.A192CBC_HS384,
    JweEncryption.A256CBC_HS512,
)

/** Create a [JweEncrypted], setting values for [JweHeader]. */
fun interface EncryptJweFun {
    suspend operator fun invoke(
        header: JweHeader,
        payload: String,
        recipientKey: JsonWebKey,
    ): KmmResult<JweEncrypted>
}


/** Create a [JweEncrypted], setting values for [JweHeader], uses ephemeral private keys. */
class EncryptJwe : EncryptJweFun {
    override suspend operator fun invoke(
        header: JweHeader,
        payload: String,
        recipientKey: JsonWebKey,
    ) = catching {
        val crv = recipientKey.curve?.toEcCurve()
            ?: throw IllegalArgumentException("No curve in recipient key")
        val ephemeralKeyPair = KeyAgreementPrivateValue.ECDH.Ephemeral(crv)
        val jweEncryption = header.encryption
            ?: throw IllegalArgumentException("No encryption in JWE header")
        val jweHeader = header.copy(
            jsonWebKey = recipientKey,
            ephemeralKeyPair = ephemeralKeyPair.publicValue.asPublicKey().jsonWebKey
        )
        JweUtils.encryptJwe(ephemeralKeyPair, recipientKey, jweEncryption, jweHeader, payload)
    }
}

/** Create a [JweEncrypted], setting values for [JweHeader]. */
fun interface EncryptJweSymmetricFun {
    suspend operator fun invoke(
        header: JweHeader,
        payload: String,
    ): KmmResult<JweEncrypted>
}

/** Create a [JweEncrypted], setting values for [JweHeader]. */
class EncryptJweSymmetric(
    val keyMaterial: SymmetricKey<*>,
) : EncryptJweSymmetricFun {
    override suspend operator fun invoke(
        header: JweHeader,
        payload: String,
    ) = catching {
        val jweEncryption = header.encryption
            ?: throw IllegalArgumentException("No encryption in JWE header")
        val algorithm = jweEncryption.algorithm
        require(algorithm.requiresNonce())
        require(algorithm.isAuthenticated())

        JweUtils.encryptJwe(keyMaterial, header, payload)
    }
}

/**
 * JWE with ECDH-ES (RFC 7518, 4.6), the only key management algorithm VC-K supports, as OpenID4VP 1.0, 8.3 and HAIP 1.0
 * use it: recipient and ephemeral keys are EC keys by design, other key types, e.g. ML-DSA, can only sign.
 */
object JweUtils {
    /**
     * Concat KDF for use in ECDH-ES in JWE,
     * per [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-4.6),
     * and [NIST.800-56A](http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar2.pdf)
     */
    suspend fun concatKdf(
        z: ByteArray,
        jweEncryption: JweEncryption,
        apu: ByteArray?,
        apv: ByteArray?,
    ): ByteArray {
        val digest = Digest.SHA256
        val repetitions =
            (jweEncryption.combinedEncryptionKeyLength.bits + digest.outputLength.bits - 1U) / digest.outputLength.bits
        val algId = jweEncryption.identifier.encodeToByteArray().prependWith4BytesSize()
        val apuEncoded = apu?.prependWith4BytesSize() ?: 0.encodeTo4Bytes()
        val apvEncoded = apv?.prependWith4BytesSize() ?: 0.encodeTo4Bytes()
        val keyLength = jweEncryption.combinedEncryptionKeyLength.bits.toInt().encodeTo4Bytes()
        val otherInfo = algId + apuEncoded + apvEncoded + keyLength + byteArrayOf()
        val output = (1..repetitions.toInt()).fold(byteArrayOf()) { acc, step ->
            acc + digest.digest(step.encodeTo4Bytes() + z + otherInfo)
        }
        return output.take(jweEncryption.combinedEncryptionKeyLength.bytes.toInt()).toByteArray()
    }

    internal suspend fun encryptJwe(
        ephemeralKeyPair: KeyAgreementPrivateValue.ECDH,
        recipientKey: JsonWebKey,
        jweEncryption: JweEncryption,
        jweHeader: JweHeader,
        payload: String,
    ): JweEncrypted {
        val cryptoPublicKey = recipientKey.toPublicKey()
        require(cryptoPublicKey is EcdsaPublicKey)
        val z = ephemeralKeyPair.keyAgreement(cryptoPublicKey)
        val intermediateKey = concatKdf(
            z,
            jweEncryption,
            jweHeader.agreementPartyUInfo,
            jweHeader.agreementPartyVInfo,
        )
        val key = jweEncryption.algorithm.keyFromIntermediate(intermediateKey)

        val headerSerialized = joseCompliantSerializer.encodeToString(jweHeader)
        val aad = headerSerialized.encodeToByteArray()
        val aadForCipher = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encodeToByteArray(aad)
        val bytes = payload.encodeToByteArray()
        val sealedBox = key.encrypt(data = bytes, authenticatedData = aadForCipher)

        return JweEncrypted(jweHeader, aad, null, sealedBox.nonce, sealedBox.encryptedData, sealedBox.authTag)
    }

    internal suspend fun decryptJwe(
        keyMaterial: KeyMaterial,
        header: JweHeader,
        jweObject: JweEncrypted,
    ): JweDecrypted<String> {
        val z = (keyMaterial.getUnderLyingSigner() as ECDSASigner)
            .keyAgreement(header.ephemeralKeyPair?.toPublicKey() as EcdsaPublicKey)
        val intermediateKey = concatKdf(
            z,
            header.encryption!!,
            header.agreementPartyUInfo,
            header.agreementPartyVInfo
        )
        require(header.algorithm == JweAlgorithm.ECDH_ES)
        val key = header.encryption!!.algorithm.keyFromIntermediate(intermediateKey)
        val iv = jweObject.iv
        val aad = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encodeToByteArray(jweObject.headerAsParsed)
        val ciphertext = jweObject.ciphertext
        val authTag = jweObject.authTag
        val plaintext = key.decrypt(iv, ciphertext, authTag, aad)
        val plainObject = plaintext.decodeToString()

        return JweDecrypted(header, plainObject)
    }

    @OptIn(SecretExposure::class)
    internal suspend fun encryptJwe(
        key: SymmetricKey<*>,
        jweHeader: JweHeader,
        payload: String,
    ): JweEncrypted {
        require(jweHeader.algorithm is JweAlgorithm.Symmetric)
        val keyAlgorithm = (jweHeader.algorithm as JweAlgorithm.Symmetric).algorithm
        if (key.algorithm != keyAlgorithm)
            throw IllegalArgumentException("Key algorithm mismatch: $keyAlgorithm != ${key.algorithm}")

        val contentKey = jweHeader.encryption!!.algorithm.randomAuthenticatedKey()
        val encryptedKey = key.encrypt(contentKey.jsonWebKeyBytes)

        val headerWithContentKeyParams = jweHeader.copy(
            initializationVector = if (encryptedKey.hasNonce()) encryptedKey.nonce else null,
            authenticationTag = if (encryptedKey.isAuthenticated()) encryptedKey.authTag else null,
        )
        val headerSerialized = joseCompliantSerializer.encodeToString(headerWithContentKeyParams)
        val aad = headerSerialized.encodeToByteArray()
        val aadForCipher = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encodeToByteArray(aad)
        val bytes = payload.encodeToByteArray()
        val sealedBox = contentKey.encrypt(bytes, aadForCipher)

        return JweEncrypted(
            headerWithContentKeyParams,
            aad,
            encryptedKey.encryptedData,
            sealedBox.nonce,
            sealedBox.encryptedData,
            sealedBox.authTag
        )
    }

    internal suspend fun decryptJwe(
        key: SymmetricKey<*>,
        jweObject: JweEncrypted,
        header: JweHeader,
    ): JweDecrypted<String> {
        val keyAlgorithm = (header.algorithm as JweAlgorithm.Symmetric).algorithm
        if (key.algorithm != keyAlgorithm)
            throw IllegalArgumentException("Key algorithm mismatch: $keyAlgorithm != ${key.algorithm}")
        val keyWrapAlgorithm = key.algorithm
        require(!keyWrapAlgorithm.hasDedicatedMac()) { "Unsupported key type: $key" }
        val encryptedKey = jweObject.encryptedKey
            ?: throw IllegalArgumentException("No encrypted key in JWE")

        @Suppress("UNCHECKED_CAST")
        val contentKeyBytes = if (keyWrapAlgorithm.isAuthenticated()) {
            val authTag = header.authenticationTag
                ?: throw IllegalArgumentException("No authentication tag in JWE header")
            if (keyWrapAlgorithm.requiresNonce()) {
                (key as SymmetricKey<SymmetricEncryptionAlgorithm.AuthenticatedRequiringNonce>).decrypt(
                    nonce = header.initializationVector
                        ?: throw IllegalArgumentException("No initialization vector in JWE header"),
                    encryptedData = encryptedKey,
                    authTag = authTag,
                )
            } else {
                (key as SymmetricKey<SymmetricEncryptionAlgorithm.AuthenticatedWithoutNonce>).decrypt(
                    encryptedData = encryptedKey,
                    authTag = authTag,
                )
            }
        } else {
            if (keyWrapAlgorithm.requiresNonce()) {
                (key as SymmetricKey<SymmetricEncryptionAlgorithm.UnauthenticatedRequiringNonce>).decrypt(
                    nonce = header.initializationVector
                        ?: throw IllegalArgumentException("No initialization vector in JWE header"),
                    encryptedData = encryptedKey,
                )
            } else {
                (key as SymmetricKey<SymmetricEncryptionAlgorithm.UnauthenticatedWithoutNonce>).decrypt(
                    encryptedData = encryptedKey,
                )
            }
        }
        val contentKey = header.encryption!!.algorithm.keyFromIntermediate(contentKeyBytes)

        val iv = jweObject.iv
        val aad = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encodeToByteArray(jweObject.headerAsParsed)
        val ciphertext = jweObject.ciphertext
        val authTag = jweObject.authTag
        val plaintext = contentKey.decrypt(iv, ciphertext, authTag, aad)
        val plainObject = plaintext.decodeToString()

        return JweDecrypted(header, plainObject)
    }
}

/** Decrypt a [JweEncrypted] object*/
fun interface DecryptJweFun {
    suspend operator fun invoke(
        jweObject: JweEncrypted,
    ): KmmResult<JweDecrypted<String>>
}

/**
 * Decrypts JWE payloads using the recipient's key material.
 * Use when handling encrypted messages targeted at the holder's key.
 */
class DecryptJwe(
    val keyMaterial: KeyMaterial,
) : DecryptJweFun {
    override suspend operator fun invoke(
        jweObject: JweEncrypted,
    ) = catching {
        val header = jweObject.header
        val alg = header.algorithm
            ?: throw IllegalArgumentException("No algorithm in JWE header")
        require(alg == JweAlgorithm.ECDH_ES)
        val enc = header.encryption
            ?: throw IllegalArgumentException("No encryption in JWE header")
        require(enc.algorithm.requiresNonce())
        require(enc.algorithm.isAuthenticated())
        val epk = header.ephemeralKeyPair
            ?: throw IllegalArgumentException("No epk in JWE header")
        require(epk.toPublicKey() is EcdsaPublicKey)
        JweUtils.decryptJwe(keyMaterial, header, jweObject)
    }

}

/**
 * Decrypts JWE payloads with the ephemeral key referenced by the JWE's `kid` header, as per
 * [OpenID4VP 1.0, 8.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-encrypted-responses).
 *
 * Consumes the ephemeral key from [ephemeralEncryptionKeyService], so that it decrypts at most one response.
 */
class DecryptJweWithEphemeralKey(
    private val ephemeralEncryptionKeyService: EphemeralEncryptionKeyService,
    /** Long-lived key to fall back to, for client identifier schemes without client metadata in the request. */
    private val fallbackKeyMaterial: KeyMaterial? = null,
) : DecryptJweFun {
    override suspend operator fun invoke(
        jweObject: JweEncrypted,
    ) = catching {
        val keyId = jweObject.header.keyId
        val keyMaterial = keyId?.let { ephemeralEncryptionKeyService.consumeKey(it) }
            ?: fallbackKeyMaterial?.takeIf { keyId == null || it.identifier == keyId }
            ?: throw IllegalArgumentException("No decryption key for kid ${jweObject.header.keyId}")
        DecryptJwe(keyMaterial)(jweObject).getOrThrow()
    }
}

/**
 * Decrypts JWE payloads using a shared symmetric key.
 * Use when the content is encrypted for a pre-shared secret between parties.
 */
class DecryptJweSymmetric(
    val keyMaterial: SymmetricKey<*>,
) : DecryptJweFun {
    override suspend operator fun invoke(
        jweObject: JweEncrypted,
    ) = catching {
        val header = jweObject.header
        if (header.algorithm == null) throw IllegalArgumentException("No algorithm in JWE header")
        val enc = header.encryption
            ?: throw IllegalArgumentException("No encryption in JWE header")
        val algorithm = enc.algorithm
        require(algorithm.requiresNonce())
        require(algorithm.isAuthenticated())

        JweUtils.decryptJwe(keyMaterial, jweObject, header)
    }
}


/**
 * Clients need to retrieve the URL passed in as the only argument, and parse the content to [JsonWebKeySet].
 */
fun interface JwkSetRetrieverFunction {
    suspend operator fun invoke(url: String): JsonWebKeySet?
}

/**
 * Clients get the parsed [JwsCompact] and need to provide a set of keys, which will be used for verification one-by-one.
 */
fun interface PublicJsonWebKeyLookup {
    suspend operator fun invoke(
        jwsObject: JwsCompact<JwsHeader, *>,
    ): Set<JsonWebKey>?
}

fun interface VerifyJwsSignatureFun {
    suspend operator fun invoke(
        jwsObject: JwsCompact<JwsHeader, *>,
        publicKey: PublicKey,
    ): KmmResult<SignatureVerifier.Success>
}

/**
 * Verifies a JWS signature against a provided public key.
 * Use when the verification key is already resolved out of band.
 *
 * Rejects a JWS whose `crit` header names a member not in [processedCriticalHeaders], see
 * [RFC 7515, Section 4.1.11](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.11).
 */
class VerifyJwsSignature @JvmOverloads constructor(
    val verifySignature: VerifySignatureFun = VerifySignature(),
    /** Names of the header members the caller processes, and that may therefore be listed in `crit`. */
    val processedCriticalHeaders: Set<String> = emptySet(),
) : VerifyJwsSignatureFun {
    override suspend operator fun invoke(
        jwsObject: JwsCompact<JwsHeader, *>,
        publicKey: PublicKey,
    ) = catching {
        jwsObject.header.requireCriticalProcessed(processedCriticalHeaders)
        val jwsAlgorithm = jwsObject.header.algorithm
        require(jwsAlgorithm is JwsAlgorithm.Signature) { "Algorithm not supported: $jwsAlgorithm" }
        verifySignature(
            jwsObject.signatureInput,
            jwsObject.signature,
            jwsAlgorithm.algorithm,
            publicKey,
        ).getOrThrow()
    }
}

fun interface VerifyJwsSignatureWithKeyFun {
    suspend operator fun invoke(
        jwsObject: JwsCompact<JwsHeader, *>,
        signer: JsonWebKey,
    ): KmmResult<SignatureVerifier.Success>
}

/**
 * Verifies a JWS signature using a JSON Web Key.
 * Use when the signer key is available in JWK form.
 */
class VerifyJwsSignatureWithKey @JvmOverloads constructor(
    val verifyJwsSignature: VerifyJwsSignatureFun = VerifyJwsSignature(),
) : VerifyJwsSignatureWithKeyFun {
    override suspend operator fun invoke(
        jwsObject: JwsCompact<JwsHeader, *>,
        signer: JsonWebKey,
    ) = catching { verifyJwsSignature(jwsObject, signer.toPublicKey()).getOrThrow() }
}

fun interface VerifyJwsSignatureWithCnfFun {
    suspend operator fun invoke(
        jwsObject: JwsCompact<JwsHeader, *>,
        cnf: ConfirmationClaim,
    ): Boolean
}

/**
 * Verifies a JWS signature using the confirmation claim (cnf) key material.
 * Use when tokens bind signatures to a subject key in the payload.
 */
class VerifyJwsSignatureWithCnf @JvmOverloads constructor(
    val verifyJwsSignature: VerifyJwsSignatureFun = VerifyJwsSignature(),
    /**
     * Need to implement if JSON web keys in JWS headers are referenced by a `kid`, and need to be retrieved from
     * the `jku`.
     */
    val jwkSetRetriever: JwkSetRetrieverFunction = JwkSetRetrieverFunction { null },
) : VerifyJwsSignatureWithCnfFun {
    override suspend operator fun invoke(
        jwsObject: JwsCompact<JwsHeader, *>,
        cnf: ConfirmationClaim,
    ) = cnf.loadPublicKeys().any { verifyJwsSignature(jwsObject, it).isSuccess }

    /**
     * Loads all referenced [JsonWebKey]s, i.e. from [ConfirmationClaim.jsonWebKey] and [ConfirmationClaim.jsonWebKeySetUrl].
     */
    private suspend fun ConfirmationClaim.loadPublicKeys(): Set<PublicKey> =
        setOfNotNull(
            jsonWebKey?.let { catchingUnwrapped { it.toPublicKey() }.getOrNull() },
            jsonWebKeySetUrl?.let { retrieveJwkFromKeySetUrl(it, keyId) }
        )

    /**
     * Either take the single key from the JSON Web Key Set, or the one matching the keyId
     */
    private suspend fun retrieveJwkFromKeySetUrl(
        jku: String,
        keyId: String?,
    ): PublicKey? =
        jwkSetRetriever(jku)?.keys?.let { keys ->
            (keys.firstOrNull { it.keyId == keyId } ?: keys.singleOrNull())
        }?.let { catchingUnwrapped { it.toPublicKey() }.getOrNull() }

}

/**
 * Verifies a JWS against a fixed list of certificates of trusted issuers, supplied by [trustedIssuers], e.g.
 * extracted from an ETSI trust list.
 *
 * The certificate transported in [JwsHeader.certificateChain] has to be signed by one of those certificates,
 * see [requireTrustedSigningCertificate] for the exact rules. Any other key material asserted by the JWS
 * ([JwsHeader.jsonWebKey], [JwsHeader.keyId], [JwsHeader.jsonWebKeySetUrl]) is ignored, a JWS without `x5c`
 * can never be verified by this.
 *
 * Use this to verify issuer signatures on credentials, i.e. the SD-JWT or VC-JWS signed by the issuer. Note
 * that holder signatures (key binding, proof of possession, a signed presentation) are self-asserted by design,
 * so [VerifyJwsObject] is the correct choice for those.
 */
class VerifyJwsObjectTrustedCertificate @JvmOverloads constructor(
    val verifyJwsSignature: VerifyJwsSignatureFun = VerifyJwsSignature(),
    val trustedIssuers: TrustedCertificates,
) : VerifyJwsObjectFun {
    override suspend operator fun invoke(jwsObject: JwsCompact<JwsHeader, *>) = catching {
        val signingCertificate = jwsObject.header.parseCertificateChain()
            .requireTrustedSigningCertificate(trustedIssuers)
        verifyJwsSignature(jwsObject, signingCertificate.publicKey).getOrThrow()
    }
}

fun interface VerifyJwsObjectFun {
    suspend operator fun invoke(
        jwsObject: JwsCompact<JwsHeader, *>,
    ): KmmResult<SignatureVerifier.Success>
}

/**
 * Verifies a JWS against the key material asserted by the JWS itself, i.e. its header values
 * (see [JwsHeader.jsonWebKey], [JwsHeader.keyId], [JwsHeader.certificateChain]) or a JSON web key set
 * referenced by [JwsHeader.jsonWebKeySetUrl].
 *
 * This makes **no trust decision**: it only establishes that the JWS is internally consistent, i.e. signed by
 * whoever the JWS claims signed it. Use it where a self-asserted key is the correct input (holder key binding,
 * proof of possession, DPoP). Where the signer needs to be an entity from a trust list, use
 * [VerifyJwsObjectTrusted] instead.
 */
class VerifyJwsObject @JvmOverloads constructor(
    val verifyJwsSignature: VerifyJwsSignatureFun = VerifyJwsSignature(),
    /**
     * Need to implement if JSON web keys in JWS headers are referenced by a `kid`, and need to be retrieved from
     * the `jku`.
     */
    val jwkSetRetriever: JwkSetRetrieverFunction = JwkSetRetrieverFunction { null },
) : VerifyJwsObjectFun {

    override suspend operator fun invoke(
        jwsObject: JwsCompact<JwsHeader, *>,
    ) = catching {
        require(jwsObject.loadPublicKeys().any { verifyJwsSignature(jwsObject, it).isSuccess }) {
            "Invalid Signature"
        }
        SignatureVerifier.Success
    }

    /**
     * Returns a list of public keys that may have been used to sign this [JwsCompact]
     * by evaluating its header values (see [JwsHeader.jsonWebKey], [JwsHeader.jsonWebKeySetUrl]).
     */
    private suspend fun JwsCompact<JwsHeader, *>.loadPublicKeys(): Set<PublicKey> =
        header.publicKey?.let { setOf(it) }
            ?: header.jsonWebKeySetUrl?.let {
                retrieveJwkFromKeySetUrl(it, header.keyId)?.let { setOf(it) }
            } ?: setOf()

    /**
     * Either take the single key from the JSON Web Key Set, or the one matching the keyId
     */
    private suspend fun retrieveJwkFromKeySetUrl(
        jku: String,
        keyId: String?,
    ): PublicKey? =
        jwkSetRetriever(jku)?.keys?.let { keys ->
            (keys.firstOrNull { it.keyId == keyId } ?: keys.singleOrNull())
        }?.let { catchingUnwrapped { it.toPublicKey() }.getOrNull() }

}

/**
 * Verifies a JWS against a fixed set of trusted keys, e.g. entries of a trust list, supplied by [trustedKeys].
 *
 * Those keys are the *only* accepted signers: key material asserted by the JWS itself
 * ([JwsHeader.jsonWebKey], [JwsHeader.keyId], [JwsHeader.certificateChain], [JwsHeader.jsonWebKeySetUrl])
 * never supplies a verification key. If the header does assert a key, it must be contained in [trustedKeys],
 * otherwise verification fails.
 *
 * Note that this does not build a certificate path to a trust anchor, it compares public keys.
 */
class VerifyJwsObjectTrusted @JvmOverloads constructor(
    val verifyJwsSignature: VerifyJwsSignatureFun = VerifyJwsSignature(),
    val trustedKeys: PublicJsonWebKeyLookup,
) : VerifyJwsObjectFun {
    override suspend operator fun invoke(jwsObject: JwsCompact<JwsHeader, *>) = catching {
        val trusted = trustedKeys(jwsObject)
            ?.mapNotNull { catchingUnwrapped { it.toPublicKey() }.getOrNull() }
            ?.toSet() ?: setOf()
        require(trusted.isNotEmpty()) { "No trusted keys" }
        // If the JWS names its signer, that signer has to be trusted, we don't fall back to the other entries
        val candidates = jwsObject.header.publicKey?.let { headerKey ->
            require(headerKey in trusted) { "Signer asserted in JWS header is not trusted" }
            setOf(headerKey)
        } ?: trusted
        require(candidates.any { verifyJwsSignature(jwsObject, it).isSuccess }) {
            "Invalid Signature"
        }
        SignatureVerifier.Success
    }
}

/**
 * Verifies a JWS object and additionally validates JAdES-B-B requirements.
 * Ensures that the JWS signature is valid using `VerifyJwsObject` and further enforces
 * the integrity of the signing certificate chain by validating the `x5t#o`
 * (X.509 certificate thumbprint) header parameter against the leaf certificate
 * in the `x5c` chain.
 *
 * As it processes `x5t#o`, its default [verifyJwsObject] accepts `x5t#o` in the `crit` header.
 */
class VerifyJwsObjectJades @JvmOverloads constructor(
    val verifyJwsObject: VerifyJwsObjectFun = VerifyJwsObject(
        verifyJwsSignature = VerifyJwsSignature(processedCriticalHeaders = setOf(X5T_O))
    ),
) : VerifyJwsObjectFun {

    @Serializable
    private data class JadesX5tO(
        @SerialName("digAlg") val digAlg: String,
        @SerialName("digVal") val digVal: String
    )

    override suspend operator fun invoke(jwsObject: JwsCompact<JwsHeader, *>): KmmResult<SignatureVerifier.Success> = catching {
        verifyJwsObject(jwsObject).getOrThrow()
        validateX5tO(jwsObject).getOrThrow()
        SignatureVerifier.Success
    }

    /**
     * Validates the 'x5t#o' parameter against the leaf certificate of the 'x5c' chain.
     * The calculated thumbprint of the leaf certificate must match the value from `x5t#o`
     */
    private suspend fun validateX5tO(jwsObject: JwsCompact<JwsHeader, *>): KmmResult<Unit> = catching {
        val headerJsonStr = jwsObject.raw.plainProtectedHeader.decodeToString()
        val rawHeaderJson = joseCompliantSerializer.parseToJsonElement(headerJsonStr).jsonObject
        val x5tOElement = rawHeaderJson[X5T_O] ?: return@catching
        val x5tO = joseCompliantSerializer.decodeFromJsonElement<JadesX5tO>(x5tOElement)

        val certChain = jwsObject.header.certificateChain
            ?: throw IllegalArgumentException("JAdES Compliance Failure: 'x5t#o' parameter requires an 'x5c' certificate chain.")

        val digestAlgorithm = parseJadesDigestAlgorithm(x5tO.digAlg)

        val certBytes = certChain.first()
        val calculatedHash = digestAlgorithm.digest(certBytes)
        val calculatedB64Url = calculatedHash.encodeToString(Base64UrlStrict)

        require(calculatedB64Url == x5tO.digVal) {
            "JAdES Integrity Violation: The calculated certificate thumbprint does not match 'x5t#o'."
        }
    }

    private companion object {
        const val X5T_O = "x5t#o"
    }

    /**
     * Parses the JAdES digest algorithm string into a [Digest] instance.
     * Throws [IllegalArgumentException] if the algorithm is forbidden (like SHA-256 in x5t#o) or unsupported.
     */
    private fun parseJadesDigestAlgorithm(alg: String): Digest {
        return when (alg.lowercase()) {
            "sha-256", "s256" -> throw IllegalArgumentException(
                "JAdES Compliance Failure: 'sha-256' is forbidden in 'x5t#o'. Use 'x5t#256' instead."
            )

            "sha-384", "s384" -> Digest.SHA384
            "sha-512", "s512" -> Digest.SHA512
            else -> throw IllegalArgumentException(
                "Unsupported JAdES digest algorithm: '$alg'. System supports 'sha-384' or 'sha-512'."
            )
        }
    }
}

/**
 * Requires that `crit` lists only members in [processed], and is not empty, see
 * [RFC 7515, Section 4.1.11](https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.11).
 */
@Throws(IllegalArgumentException::class)
internal fun JwsHeader.requireCriticalProcessed(processed: Set<String> = emptySet()) {
    crit?.let { crit ->
        require(crit.isNotEmpty()) { "Empty crit header" }
        crit.firstOrNull { it !in processed }?.let {
            throw IllegalArgumentException("Unprocessed critical header: $it")
        }
    }
}

/**
 * Derives the key, for use in content encryption in JWE,
 * per [RFC 7518](https://datatracker.ietf.org/doc/html/rfc7518#section-5.2.2.1)
 */
@Suppress("UNCHECKED_CAST")
private fun SymmetricEncryptionAlgorithm<*, *>.keyFromIntermediate(
    jweKeyBytes: ByteArray,
): SymmetricKey<SymmetricEncryptionAlgorithm.AuthenticatedRequiringNonce> {
    requireAuthenticatedWithNonce()
    return (if (hasDedicatedMac())
        keyFrom(
            jweKeyBytes.drop(jweKeyBytes.size / 2).toByteArray(),
            jweKeyBytes.take(jweKeyBytes.size / 2).toByteArray()
        )
    else
        keyFrom(jweKeyBytes)) as SymmetricKey<SymmetricEncryptionAlgorithm.AuthenticatedRequiringNonce>
}

/** Creates a random key for content encryption in JWE. */
@Suppress("UNCHECKED_CAST")
private suspend fun SymmetricEncryptionAlgorithm<*, *>.randomAuthenticatedKey(): SymmetricKey<SymmetricEncryptionAlgorithm.AuthenticatedRequiringNonce> {
    requireAuthenticatedWithNonce()
    return randomKey() as SymmetricKey<SymmetricEncryptionAlgorithm.AuthenticatedRequiringNonce>
}

private fun SymmetricEncryptionAlgorithm<*, *>.requireAuthenticatedWithNonce() {
    require(requiresNonce()) { "Content encryption algorithm $this requires no nonce" }
    require(isAuthenticated()) { "Content encryption algorithm $this is not authenticated" }
}
