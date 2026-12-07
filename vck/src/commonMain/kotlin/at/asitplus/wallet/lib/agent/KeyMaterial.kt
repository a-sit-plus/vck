package at.asitplus.wallet.lib.agent

import at.asitplus.catching
import at.asitplus.signum.dsl.DSLConfigureFn
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JweAlgorithm
import at.asitplus.signum.indispensable.josef.JwkType
import at.asitplus.signum.indispensable.josef.jsonWebKey
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.pki.CertificateExtension
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.sign
import at.asitplus.signum.indispensable.sign.signature
import io.github.aakira.napier.Napier
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.coroutines.cancellation.CancellationException
import kotlin.jvm.JvmOverloads
import kotlin.jvm.JvmStatic
import kotlin.random.Random

/**
 * Abstracts the management of key material away from cryptographic functions.
 */
interface KeyMaterial : Signer {
    val identifier: String

    fun getUnderLyingSigner(): Signer

    /**
     * May be used to transport the signing key for a COSE structure.
     * a `null` value signifies that raw public keys are used and no certificate is present
     */
    suspend fun getCertificate(): Certificate?

    val jsonWebKey: JsonWebKey
        get() = publicKey.jsonWebKey.copy(keyId = null)
}

/**
 * Key material referenced by a key id in [identifier], which can be fetched by clients from [keySetUrl].
 */
interface PublishedKeyMaterial : KeyMaterial {
    /** Can be used by clients to look up this key in a [at.asitplus.signum.indispensable.josef.JsonWebKeySet]. */
    val keySetUrl: String?

    override val jsonWebKey: JsonWebKey
        get() = publicKey.jsonWebKey.copy(keyId = identifier)
}

abstract class KeyWithSelfSignedCert(
    private val extensions: List<CertificateExtension>,
    private val customKeyId: String,
    private val lifetimeInSeconds: Long,
) : KeyMaterial {
    override val identifier: String get() = customKeyId
    private val crtMut = Mutex()
    private var _certificate: Certificate? = null

    override suspend fun getCertificate(): Certificate? {
        crtMut.withLock {
            if (_certificate == null) _certificate = Certificate.generateSelfSignedCertificate(
                publicKey,
                signatureAlgorithm,
                lifetimeInSeconds = lifetimeInSeconds,
                extensions = extensions,
            ) {
                catching { sign(it).signature }
            }.onFailure { Napier.w("Could not create self-signed certificate", it) }.getOrNull()
        }
        return _certificate
    }
}

/** The configuration of the ephemeral signing keys created in [EphemeralKeyWithoutCert] and [EphemeralKeyWithSelfSignedCert]. */
private val defaultEphemeralSignerConfiguration: DSLConfigureFn<EphemeralSignerConfiguration> = {
    ec {
        curve = ECCurve.SECP_256_R_1
        digest = Digest.SHA256
    }
}

private fun randomKeyId() = Random.nextBytes(8).encodeToString(Base16Strict).lowercase()

/**
 * Generate new key material with a random key, and a self-signed certificate, e.g. used in tests
 */
class EphemeralKeyWithSelfSignedCert private constructor(
    val signer: Signer,
    extensions: List<CertificateExtension>,
    customKeyId: String,
    lifetimeInSeconds: Long,
) : KeyWithSelfSignedCert(extensions, customKeyId, lifetimeInSeconds), Signer by signer {
    override fun getUnderLyingSigner(): Signer = signer

    companion object {
        /**
         * Creates an ephemeral key as configured in [configure], by default on P-256 with SHA-256.
         */
        @Throws(Throwable::class, CancellationException::class)
        suspend operator fun invoke(
            configure: DSLConfigureFn<EphemeralSignerConfiguration> = defaultEphemeralSignerConfiguration,
            extensions: List<CertificateExtension> = listOf(),
            customKeyId: String = randomKeyId(),
            lifetimeInSeconds: Long = 30,
        ): EphemeralKeyWithSelfSignedCert = EphemeralKeyWithSelfSignedCert(
            signer = Signer.Ephemeral(configure),
            extensions = extensions,
            customKeyId = customKeyId,
            lifetimeInSeconds = lifetimeInSeconds,
        )

        /**
         * Creates an ephemeral key like [invoke], blocking the calling thread while the key is created: for
         * constructor defaults, and for callers that can't suspend, e.g. from Java. Swift callers use [invoke].
         */
        @JvmStatic
        @JvmOverloads
        fun createBlocking(
            configure: DSLConfigureFn<EphemeralSignerConfiguration> = defaultEphemeralSignerConfiguration,
            extensions: List<CertificateExtension> = listOf(),
            customKeyId: String = randomKeyId(),
            lifetimeInSeconds: Long = 30,
        ): EphemeralKeyWithSelfSignedCert = runBlocking {
            invoke(configure, extensions, customKeyId, lifetimeInSeconds)
        }

        /**
         * Uses [signer] as the key.
         */
        @JvmOverloads
        operator fun invoke(
            signer: Signer,
            extensions: List<CertificateExtension> = listOf(),
            customKeyId: String = randomKeyId(),
            lifetimeInSeconds: Long = 30,
        ): EphemeralKeyWithSelfSignedCert = EphemeralKeyWithSelfSignedCert(
            signer = signer,
            extensions = extensions,
            customKeyId = customKeyId,
            lifetimeInSeconds = lifetimeInSeconds,
        )
    }
}

/**
 * Generate new key material with a random key, e.g. used in tests
 */
class EphemeralKeyWithoutCert private constructor(
    val signer: Signer,
    val customKeyId: String,
) : KeyMaterial, Signer by signer {
    override val identifier: String = customKeyId
    override fun getUnderLyingSigner(): Signer = signer
    override suspend fun getCertificate(): Certificate? = null

    companion object {
        /**
         * Creates an ephemeral key as configured in [configure], by default on P-256 with SHA-256.
         */
        @Throws(Throwable::class, CancellationException::class)
        suspend operator fun invoke(
            configure: DSLConfigureFn<EphemeralSignerConfiguration> = defaultEphemeralSignerConfiguration,
            customKeyId: String = randomKeyId(),
        ): EphemeralKeyWithoutCert = EphemeralKeyWithoutCert(Signer.Ephemeral(configure), customKeyId)

        /**
         * Creates an ephemeral key like [invoke], blocking the calling thread while the key is created: for
         * constructor defaults, and for callers that can't suspend, e.g. from Java. Swift callers use [invoke].
         */
        @JvmStatic
        @JvmOverloads
        fun createBlocking(
            configure: DSLConfigureFn<EphemeralSignerConfiguration> = defaultEphemeralSignerConfiguration,
            customKeyId: String = randomKeyId(),
        ): EphemeralKeyWithoutCert = runBlocking { invoke(configure, customKeyId) }

        /**
         * Uses [signer] as the key.
         */
        @JvmOverloads
        operator fun invoke(
            signer: Signer,
            customKeyId: String = randomKeyId(),
        ): EphemeralKeyWithoutCert = EphemeralKeyWithoutCert(signer, customKeyId)
    }
}

/**
 * Key that will be referenced by its [getCertificate] or the [jsonWebKey] directly embedded in proofs.
 */
abstract class SignerBasedKeyMaterial @JvmOverloads constructor(
    val signer: Signer,
    val customKeyId: String = randomKeyId(),
) : KeyMaterial, Signer by signer {
    override val identifier = customKeyId
    override fun getUnderLyingSigner() = signer
}

/**
 * Key that will be referenced by [customKeyId] in the key set published under [keySetUrl],
 * which will both be embedded in proofs.
 */
abstract class SignerBasedPublishedKeyMaterial(
    val signer: Signer,
    val customKeyId: String,
    override val keySetUrl: String?,
) : PublishedKeyMaterial, Signer by signer {
    override val identifier = customKeyId
    override fun getUnderLyingSigner() = signer
}

/** The single place turning our key material into a JSON Web Key advertised for response encryption. */
fun KeyMaterial.toEncryptionJsonWebKey(): JsonWebKey {
    publicKey.jsonWebKey.copy(keyId = identifier).run {
        require(this.type == JwkType.EC) { "Only EC keys are supported for encryption" }
        return copy(algorithm = JweAlgorithm.ECDH_ES, publicKeyUse = "enc")
    }
}
