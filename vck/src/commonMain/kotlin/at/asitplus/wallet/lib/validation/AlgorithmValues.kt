package at.asitplus.wallet.lib.validation

import at.asitplus.signum.indispensable.PublicKey
import at.asitplus.signum.indispensable.cosef.CoseAlgorithm
import at.asitplus.signum.indispensable.josef.JsonWebAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.EcdsaPublicKey

/*
 * Matching of signature algorithms against the algorithm values of `vp_formats_supported` (OpenID4VP 1.0, Appendix B),
 * e.g. `kb-jwt_alg_values` or `deviceauth_alg_values`.
 */

/**
 * Whether these algorithm values, e.g. `kb-jwt_alg_values`, accept a JWS signed with [algorithm]: if they list it, or
 * if they are `null`, i.e. absent, which restricts nothing. JWS algorithm identifiers are fully specified, so they
 * match exactly (OpenID4VP 1.0, B.3.4).
 */
fun Collection<JsonWebAlgorithm>?.acceptsJws(algorithm: JsonWebAlgorithm?): Boolean =
    this == null || (algorithm != null && algorithm in this)

/**
 * Whether these COSE algorithm values, e.g. `deviceauth_alg_values`, accept a COSE signature by [key] whose header
 * names [algorithm], by the rule of OpenID4VP 1.0, Appendix B.2.2: a value matches if it is [algorithm], or if it is
 * the fully-specified algorithm for [algorithm] and the curve of [key], e.g. ESP256 (-9) for ES256 (-7) and a P-256
 * key. `null`, i.e. absent values, restrict nothing.
 */
fun Collection<CoseAlgorithm>?.acceptsCose(algorithm: CoseAlgorithm?, key: PublicKey?): Boolean =
    this == null || (algorithm != null && any { it == algorithm || it.isFullySpecified(algorithm, key) })

/** Whether this is the fully-specified algorithm for the polymorphic [algorithm] and the curve of [key]. */
private fun CoseAlgorithm.isFullySpecified(algorithm: CoseAlgorithm, key: PublicKey?): Boolean {
    val curve = (key as? EcdsaPublicKey)?.curve ?: return false
    val fullySpecified = (this as? CoseAlgorithm.Signature)?.algorithm as? EcdsaAlgorithm ?: return false
    val polymorphic = (algorithm as? CoseAlgorithm.Signature)?.algorithm as? EcdsaAlgorithm ?: return false
    return polymorphic.requiredCurve == null && fullySpecified.requiredCurve === curve &&
            fullySpecified.digest == polymorphic.digest
}
