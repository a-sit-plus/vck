package at.asitplus.wallet.lib.openid

import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaSignatureAlgorithm
import at.asitplus.wallet.lib.agent.DEFAULT_SIGNATURE_ALGORITHM
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.oauth2.SimpleAuthorizationService

/** The types of holder keys the protocol tests run with, named for the data layers. */
internal enum class HolderKeyType(private val description: String, val algorithm: SignatureAlgorithm) {
    DEFAULT("holder key with the default algorithm", DEFAULT_SIGNATURE_ALGORITHM),
    ML_DSA_65("ML-DSA-65 holder key (RFC 9964)", MlDsaSignatureAlgorithm.ML_DSA_65);

    suspend fun create(): EphemeralKeyWithoutCert = when (this) {
        DEFAULT -> EphemeralKeyWithoutCert()
        ML_DSA_65 -> EphemeralKeyWithoutCert(configure = { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } })
    }

    /**
     * The algorithms of a verifier or issuer for the issuers' signatures, which use the default algorithm, and for the
     * signatures of this holder key.
     */
    val acceptedAlgorithms: Set<SignatureAlgorithm>
        get() = setOf(DEFAULT_SIGNATURE_ALGORITHM, algorithm)

    /** The default algorithms of an issuer for proofs of possession, and the one of this holder key. */
    val acceptedProofAlgorithms: Set<JwsAlgorithm.Signature>
        get() = SimpleAuthorizationService.DEFAULT_WALLET_ATTESTATION_ALGORITHMS + algorithm.toJwsAlgorithm()

    override fun toString() = description
}

/** Each element paired with each [HolderKeyType], for one data layer of both. */
internal fun <T> List<T>.withHolderKeyTypes(): List<Pair<T, HolderKeyType>> =
    flatMap { element -> HolderKeyType.entries.map { element to it } }
