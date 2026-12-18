package at.asitplus.wallet.lib.agent

import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.PrivateKey
import at.asitplus.signum.indispensable.SecretExposure
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.fromAsn1
import at.asitplus.signum.indispensable.pki.Certificate
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPrivateKey
import at.asitplus.signum.indispensable.sign.Signer
import at.asitplus.signum.indispensable.sign.signerFor
import at.asitplus.wallet.lib.utils.DefaultMapStore
import at.asitplus.wallet.lib.utils.MapStore
import kotlin.coroutines.cancellation.CancellationException

/**
 * Creates one ephemeral encryption key for every authentication request, and recovers it once the response to that
 * request comes in, as required by
 * [OpenID4VP 1.0, 8.3](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html#name-encrypted-responses),
 * and by
 * [OpenID4VC HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html).
 *
 * Private keys are kept PKCS#8-PEM-encoded in [identifierToPrivateKeyPem], so that deployments running several
 * instances can synchronize them between the instance that created the request and the instance receiving the response,
 * by passing the same sort of [MapStore] implementation they use for the other stores of e.g. `OpenId4VpVerifier`.
 * Verifiers remove the key of every request they process a response to, see [discardKey], but keys of abandoned
 * flows, i.e. without any response, are never consumed, so entries need to be evicted eventually, which
 * [DefaultMapStore] does after its `lifetime`.
 * Attackers might extract the `kid` from a request sent to the other party,
 * and trick us into decrypting a forged response with that `kid` in the header,
 * leading us into consuming the key, and burning that session for the righteous party.
 * We've decided to take this risk, as keys are, per definition, short-lived and used for one request/response only.
 */
class EphemeralEncryptionKeyService(
    private val identifierToPrivateKeyPem: MapStore<String, String> = DefaultMapStore(),
) {

    /**
     * Creates and stores a fresh key, to be advertised in the client metadata of a single authentication request.
     * Pass an [identifier] to look the key up by something other than its own random [KeyMaterial.identifier],
     * e.g. by the `state` of the request, when the response won't carry a key identifier.
     */
    @OptIn(SecretExposure::class)
    suspend fun createKey(identifier: String? = null): KeyMaterial {
        // Stays on P-256: the key is used for ECDH-ES only
        val signer = Signer.Ephemeral {
            ec {
                curve = ECCurve.SECP_256_R_1
                digest = Digest.SHA256
            }
        }
        return (identifier?.let { EphemeralKeyWithoutCert(signer, customKeyId = it) }
            ?: EphemeralKeyWithoutCert(signer)).also {
            identifierToPrivateKeyPem.put(it.identifier, signer.exportPrivateKey().asn1.toPem())
        }
    }

    /**
     * Loads and removes the key stored under [identifier], i.e. every key decrypts at most one response, matching the
     * single-use lifecycle of the authentication request it belongs to.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun consumeKey(identifier: String): KeyMaterial? =
        identifierToPrivateKeyPem.remove(identifier)?.toKeyMaterial(identifier)

    /**
     * Removes the key stored under [identifier] without decoding it, e.g. when the response to its request has been
     * processed without decrypting anything. Does nothing if no key is stored under [identifier].
     */
    suspend fun discardKey(identifier: String) {
        identifierToPrivateKeyPem.remove(identifier)
    }

    private suspend fun String.toKeyMaterial(identifier: String): KeyMaterial {
        val privateKey = PrivateKey.fromAsn1(this)
        require(privateKey is EcdsaPrivateKey.WithPublicKey) { "Not an EC private key: $identifier" }
        return EphemeralEncryptionKey(
            signer = EcdsaAlgorithm.withSHA256.signerFor(privateKey),
            identifier = identifier,
        )
    }
}

/** Key material recovered from [EphemeralEncryptionKeyService], used for key agreement only. */
private class EphemeralEncryptionKey(signer: Signer, identifier: String) : SignerBasedKeyMaterial(signer, identifier) {
    override suspend fun getCertificate(): Certificate? = null
}

