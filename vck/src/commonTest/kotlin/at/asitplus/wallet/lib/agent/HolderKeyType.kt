package at.asitplus.wallet.lib.agent

import at.asitplus.signum.dsl.mlDsa
import at.asitplus.signum.indispensable.sign.mldsa.MlDsaParameterSet

/** The types of holder keys tests of holder binding run with, named for the data layers. */
internal enum class HolderKeyType(private val description: String) {
    DEFAULT("holder key with the default algorithm"),
    ML_DSA_65("ML-DSA-65 holder key (RFC 9964)");

    suspend fun create(): EphemeralKeyWithoutCert = when (this) {
        DEFAULT -> EphemeralKeyWithoutCert()
        ML_DSA_65 -> EphemeralKeyWithoutCert(configure = { mlDsa { parameterSet = MlDsaParameterSet.ML_DSA_65 } })
    }

    override fun toString() = description
}

/** Each element paired with each [HolderKeyType], for one data layer of both. */
internal fun <T> List<T>.withHolderKeyTypes(): List<Pair<T, HolderKeyType>> =
    flatMap { element -> HolderKeyType.entries.map { element to it } }
