package at.asitplus.wallet.lib.agent

import at.asitplus.signum.indispensable.Digest
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.josef.JsonWebKey
import at.asitplus.signum.indispensable.josef.JweAlgorithm
import at.asitplus.signum.indispensable.josef.JwkType
import at.asitplus.signum.indispensable.josef.toJsonWebKey
import at.asitplus.signum.indispensable.pki.X509Certificate
import at.asitplus.signum.indispensable.pki.X509CertificateExtension
import at.asitplus.signum.indispensable.toX509SignatureAlgorithm
import at.asitplus.signum.supreme.asKmmResult
import at.asitplus.signum.supreme.sign.EphemeralKey
import at.asitplus.signum.supreme.sign.Signer
import io.github.aakira.napier.Napier
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.jvm.JvmOverloads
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
    suspend fun getCertificate(): X509Certificate?

    val jsonWebKey: JsonWebKey
        get() = publicKey.toJsonWebKey(null)
}

/**
 * Key material referenced by a key id in [identifier], which can be fetched by clients from [keySetUrl].
 */
interface PublishedKeyMaterial : KeyMaterial {
    /** Can be used by clients to look up this key in a [at.asitplus.signum.indispensable.josef.JsonWebKeySet]. */
    val keySetUrl: String?

    override val jsonWebKey: JsonWebKey
        get() = publicKey.toJsonWebKey(identifier)
}

abstract class KeyWithSelfSignedCert(
    private val extensions: List<X509CertificateExtension>,
    private val customKeyId: String,
    private val lifetimeInSeconds: Long,
) : KeyMaterial {
    override val identifier: String get() = customKeyId
    private val crtMut = Mutex()
    private var _certificate: X509Certificate? = null

    override suspend fun getCertificate(): X509Certificate? {
        crtMut.withLock {
            if (_certificate == null) _certificate = X509Certificate.generateSelfSignedCertificate(
                publicKey,
                signatureAlgorithm.toX509SignatureAlgorithm().getOrThrow(),
                lifetimeInSeconds = lifetimeInSeconds,
                extensions = extensions,
            ) {
                sign(it).asKmmResult()
            }.onFailure { Napier.w("Could not create self-signed certificate", it) }.getOrNull()
        }
        return _certificate
    }
}

/**
 * Generate new key material with a random key, and a self-signed certificate, e.g. used in tests
 */
class EphemeralKeyWithSelfSignedCert @JvmOverloads constructor(
    val key: EphemeralKey = EphemeralKey {
        ec {
            curve = ECCurve.SECP_256_R_1
            digests = setOf(Digest.SHA256)
        }
    }.getOrThrow(),
    extensions: List<X509CertificateExtension> = listOf(),
    customKeyId: String = Random.nextBytes(8).encodeToString(Base16Strict).lowercase(),
    lifetimeInSeconds: Long = 30,
) : KeyWithSelfSignedCert(extensions, customKeyId, lifetimeInSeconds), Signer by key.signer().getOrThrow() {
    override fun getUnderLyingSigner(): Signer = key.signer().getOrThrow()
}

/**
 * Generate new key material with a random key, e.g. used in tests
 */
class EphemeralKeyWithoutCert @JvmOverloads constructor(
    val key: EphemeralKey = EphemeralKey {
        ec {
            curve = ECCurve.SECP_256_R_1
            digests = setOf(Digest.SHA256)
        }
    }.getOrThrow(),
    val customKeyId: String = Random.nextBytes(8).encodeToString(Base16Strict).lowercase(),
) : KeyMaterial, Signer by key.signer().getOrThrow() {
    override val identifier: String = customKeyId
    override fun getUnderLyingSigner(): Signer = key.signer().getOrThrow()
    override suspend fun getCertificate(): X509Certificate? = null
}

/**
 * Key that will be referenced by its [getCertificate] or the [jsonWebKey] directly embedded in proofs.
 */
abstract class SignerBasedKeyMaterial @JvmOverloads constructor(
    val signer: Signer,
    val customKeyId: String = Random.nextBytes(8).encodeToString(Base16Strict).lowercase(),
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
    publicKey.toJsonWebKey(identifier).run {
        require(this.type == JwkType.EC) { "Only EC keys are supported for encryption" }
        return copy(algorithm = JweAlgorithm.ECDH_ES, publicKeyUse = "enc")
    }
}