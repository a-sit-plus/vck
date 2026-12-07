package at.asitplus.wallet.lib

import at.asitplus.signum.dsl.DSLConfigureFn
import at.asitplus.signum.dsl.EphemeralSignerConfiguration
import at.asitplus.signum.dsl.ec
import at.asitplus.signum.indispensable.ECCurve
import at.asitplus.signum.indispensable.digest.Digest

/**
 * Configures an ephemeral ES256 key (P-256), for tests about ES256 itself rather than about the default algorithm,
 * e.g. ones that compare encoded bytes, or that need a P-256 key for ECDH, as the device MAC of ISO/IEC 18013-5 does.
 */
internal val es256Key: DSLConfigureFn<EphemeralSignerConfiguration> = {
    ec {
        curve = ECCurve.SECP_256_R_1
        digest = Digest.SHA256
    }
}
