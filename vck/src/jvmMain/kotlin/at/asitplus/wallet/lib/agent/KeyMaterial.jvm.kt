package at.asitplus.wallet.lib.agent

import at.asitplus.signum.dsl.JCAProviderRef
import at.asitplus.signum.indispensable.cosef.io.Base16Strict
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.supreme.os.JKSProvider
import io.matthewnelson.encoding.core.Encoder.Companion.encodeToString
import kotlinx.coroutines.runBlocking
import java.security.KeyStore
import kotlin.random.Random

/**
 * [KeyMaterial] based on an initialized, loaded [KeyStore] object.
 * @param keyAlias non-null alias of the private key used for signing
 * @param providerName optional name of the JCA provider to use
 * @param privateKeyPassword optional private key password
 * @param certAlias optional alias for the certificate to return when invoking [getCertificate]
 * @param customKeyId identifier to use, with a default random value
 */
class KeyStoreMaterial
@JvmOverloads constructor(
    private val keyStore: KeyStore,
    keyAlias: String,
    privateKeyPassword: CharArray? = null,
    providerName: String? = null,
    private val certAlias: String? = null,
    customKeyId: String = Random.nextBytes(8).encodeToString(Base16Strict).lowercase(),
) : SignerBasedKeyMaterial(
    signer = runBlocking {
        JKSProvider {
            withBackingObject { store = keyStore }
        }.getSignerForKey(keyAlias) {
            this.privateKeyPassword = privateKeyPassword
            provider = JCAProviderRef.Of(providerName)
        }
    },
    customKeyId = customKeyId
) {
    override suspend fun getCertificate(): Certificate? =
        certAlias?.let { Certificate.fromAsn1(keyStore.getCertificate(it).encoded) }

    fun getCertificateChain(): List<Certificate>? =
        certAlias?.let { keyStore.getCertificateChain(it).map { Certificate.fromAsn1(it.encoded) } }
}

/**
 * [KeyMaterial] based on an initialized, loaded [KeyStore] object, which will use [PublishedKeyMaterial].
 * @param keyAlias non-null alias of the private key used for signing
 * @param providerName optional name of the JCA provider to use
 * @param privateKeyPassword optional private key password
 * @param certAlias optional alias for the certificate to return when invoking [getCertificate]
 * @param keySetUrl URL where this key is published
 * @param customKeyId identifier for the key set published under [keySetUrl]
 */
class PublishedKeyStoreMaterial
@JvmOverloads constructor(
    private val keyStore: KeyStore,
    keyAlias: String,
    privateKeyPassword: CharArray,
    providerName: String? = null,
    private val certAlias: String? = null,
    keySetUrl: String?,
    customKeyId: String,
) : SignerBasedPublishedKeyMaterial(
    signer = runBlocking {
        JKSProvider {
            withBackingObject { store = keyStore }
        }.getSignerForKey(keyAlias) {
            this.privateKeyPassword = privateKeyPassword
            provider = JCAProviderRef.Of(providerName)
        }
    },
    customKeyId = customKeyId,
    keySetUrl = keySetUrl,
) {
    override suspend fun getCertificate(): Certificate? =
        certAlias?.let { Certificate.fromAsn1(keyStore.getCertificate(it).encoded) }

}