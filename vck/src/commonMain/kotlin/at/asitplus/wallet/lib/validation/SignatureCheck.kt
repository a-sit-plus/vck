package at.asitplus.wallet.lib.validation

import at.asitplus.wallet.lib.jws.parseCertificateChain
import at.asitplus.catching
import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.asn1
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.cosef.CoseHeader
import at.asitplus.signum.indispensable.cosef.CoseSign1
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.signum.indispensable.josef.JwsHeader
import at.asitplus.signum.indispensable.pki.CertificateChain
import at.asitplus.signum.indispensable.pki.leaf
import at.asitplus.wallet.lib.agent.VerifySignature
import at.asitplus.wallet.lib.agent.VerifySignatureFun
import at.asitplus.wallet.lib.cbor.CoseHeaderLabels
import at.asitplus.wallet.lib.cbor.certificateChain
import at.asitplus.wallet.lib.jws.requireCriticalProcessed
import at.asitplus.wallet.lib.validation.CheckOutcome.Failed
import at.asitplus.wallet.lib.validation.CheckOutcome.Passed
import kotlin.jvm.JvmOverloads

/**
 * The outcome of verifying the signature of a signed object, and the signer material that was used.
 */
data class SignatureVerification(
    val outcome: CheckOutcome,
    /** The certificate chain transported with the signed object, for the trust check, whether or not it verified. */
    val certificateChain: CertificateChain?,
    /** The key the signature verified with, `null` if it did not verify. */
    val key: PublicKey?,
)

/**
 * Verifies the signature of a JWS or COSE_Sign1 object: cryptographic integrity only, never whether the signer is
 * trusted, which is a separate check on [SignatureVerification.certificateChain].
 *
 * The key is selected strictly:
 *  1. A key the caller passes, e.g. the `cnf` key of a credential for its key binding JWT, is the only one used;
 *     keys the object asserts itself are ignored.
 *  2. Otherwise, the object has to assert exactly one key: the leaf of its `x5c` (JWS) or `x5chain` (COSE), a `jwk`
 *     (JWS), or a `did:key` in `kid`. Different keys fail, so that an asserted key can never stand in for the
 *     certificate the trust check evaluates.
 *
 * A `jku` is never followed: no artifact in scope resolves its key that way, and following a URL the sender chose
 * "could result in server-side request forgery (SSRF) attacks" (RFC 8725, 3.10). Where a protocol does resolve keys
 * from a URL, its client retrieves them like any other HTTP request, and passes the key as `key`.
 *
 * Only asymmetric signature algorithms are accepted, never `none` or a MAC.
 */
class SignatureCheck @JvmOverloads constructor(
    private val verifySignature: VerifySignatureFun = VerifySignature(),
) {

    /**
     * Verifies [jws], with [key] if given, otherwise with the single key it asserts, see [SignatureCheck].
     * Fails for a JWS with a `crit` header, as this processes no extension members.
     */
    @JvmOverloads
    suspend fun verify(
        jws: JwsCompact<JwsHeader, *>,
        key: PublicKey? = null,
    ): SignatureVerification {
        val header = jws.header
        val chain = catching { header.parseCertificateChain() }.getOrElse {
            return SignatureVerification(Failed(it), certificateChain = null, key = null)
        }
        return verified(chain) {
            header.requireCriticalProcessed()
            val algorithm = header.algorithm
            require(algorithm is JwsAlgorithm.Signature) {
                "Algorithm ${algorithm.identifier} is not an asymmetric signature algorithm"
            }
            val signer = key ?: listOfNotNull(
                chain?.leaf?.publicKey,
                header.jsonWebKey?.toPublicKey(),
                header.keyId?.toDidKey(),
            ).single() ?: throw IllegalArgumentException("No key to verify the signature with")
            verifySignature(jws.signatureInput, jws.signature, algorithm.algorithm, signer).getOrThrow()
            signer
        }
    }

    /**
     * Verifies [cose], over [externalAad] and, for a detached payload, [detachedPayload], with [key] if given,
     * otherwise with the single key it asserts in its protected or unprotected header, see [SignatureCheck].
     * Fails if its algorithm is not protected.
     */
    @JvmOverloads
    suspend fun verify(
        cose: CoseSign1<CoseHeader, *>,
        externalAad: ByteArray = byteArrayOf(),
        detachedPayload: ByteArray? = null,
        key: PublicKey? = null,
    ): SignatureVerification {
        val chain = catching { cose.certificateChain() }.getOrElse {
            return SignatureVerification(Failed(it), certificateChain = null, key = null)
        }
        return verified(chain) {
            require(CoseHeaderLabels.ALGORITHM !in cose.unprotectedLabels) { "Algorithm is not protected" }
            val algorithm = cose.header.algorithm
            require(algorithm is CoseAlgorithm.Signature) {
                "Algorithm $algorithm is not an asymmetric signature algorithm"
            }
            val signer = key ?: listOfNotNull(
                chain?.leaf?.publicKey,
                cose.header.keyId?.decodeToString()?.toDidKey(),
            ).single() ?: throw IllegalArgumentException("No key to verify the signature with")
            val input = cose.signatureInput(externalAad, detachedPayload)
            verifySignature(input, cose.signature, algorithm.algorithm, signer).getOrThrow()
            signer
        }
    }

    private suspend fun verified(
        chain: CertificateChain?,
        verification: suspend () -> PublicKey,
    ): SignatureVerification = catching { verification() }.fold(
        onSuccess = { SignatureVerification(Passed, chain, it) },
        onFailure = { SignatureVerification(Failed(it), chain, key = null) },
    )

    /** The one key all asserted keys agree on, `null` if none is asserted. */
    private fun List<PublicKey>.single(): PublicKey? {
        val distinct = distinctBy { it.asn1.toDer().toList() }
        require(distinct.size <= 1) { "The signed object asserts different keys" }
        return distinct.firstOrNull()
    }

    /** A `kid` is a key only if it is a `did:key`, otherwise it just names a key. */
    private fun String.toDidKey(): PublicKey? =
        takeIf { it.startsWith("did:key:") }?.let { PublicKey.fromDid(it) }
}
