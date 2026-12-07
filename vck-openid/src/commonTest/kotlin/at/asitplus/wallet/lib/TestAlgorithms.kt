package at.asitplus.wallet.lib

import at.asitplus.signum.dsl.DSLConfigureFn
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest
import at.asitplus.signum.indispensable.josef.JwsAlgorithm
import at.asitplus.signum.indispensable.josef.toJwsAlgorithm
import at.asitplus.wallet.lib.agent.DEFAULT_SIGNATURE_ALGORITHM

/** The JWS algorithm of keys created without configuration, see [DEFAULT_SIGNATURE_ALGORITHM]. */
internal val defaultJwsAlgorithm: JwsAlgorithm.Signature get() = DEFAULT_SIGNATURE_ALGORITHM.toJwsAlgorithm()

/** Configures an ephemeral ES256 key, for tests about ES256 itself rather than about the default algorithm. */
internal val es256Key: DSLConfigureFn<EphemeralSignerConfiguration> = {
    ec {
        curve = ECCurve.SECP_256_R_1
        digest = Digest.SHA256
    }
}
