package at.asitplus.wallet.lib.agent

import at.asitplus.signum.UnsupportedCryptoException
import at.asitplus.signum.dsl.DSLConfigureFn
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.WellKnownDigest
import at.asitplus.signum.indispensable.nativeDigest
import at.asitplus.signum.indispensable.sign.EcdsaAlgorithm
import at.asitplus.signum.indispensable.sign.SignatureAlgorithm

/**
 * The signature algorithm VC-K uses where no other one is configured: for ephemeral keys, e.g. the default key
 * material of holders, verifiers and issuers, and for the algorithms they advertise and accept by default.
 *
 * It is ECDSA with SHA-256, i.e. JWS `ES256` and COSE `ES256` (-7) on P-256, which HAIP 1.0, Section 7 requires every
 * issuer, verifier and wallet to support. That is a minimum, not exclusive use: configure other algorithms where
 * needed. The digests of SD-JWT and mdoc credentials do not depend on it (HAIP 1.0, Section 8).
 */
val DEFAULT_SIGNATURE_ALGORITHM: SignatureAlgorithm = EcdsaAlgorithm.withSHA256

/** Configures an ephemeral key for [DEFAULT_SIGNATURE_ALGORITHM]. */
internal val defaultEphemeralSignerConfiguration: DSLConfigureFn<EphemeralSignerConfiguration> = {
    when (val algorithm = DEFAULT_SIGNATURE_ALGORITHM) {
        is EcdsaAlgorithm -> ec {
            curve = algorithm.curve()
            digest = algorithm.digest as? WellKnownDigest
                ?: throw UnsupportedCryptoException("No ephemeral key configuration for $algorithm")
        }

        else -> throw UnsupportedCryptoException("No ephemeral key configuration for $algorithm")
    }
}

/** The required curve of this algorithm, or else the built-in curve whose native digest is its digest. */
private fun EcdsaAlgorithm.curve(): ECCurve = requiredCurve
    ?: listOf(ECCurve.SECP_256_R_1, ECCurve.SECP_384_R_1, ECCurve.SECP_521_R_1).first { it.nativeDigest == digest }
