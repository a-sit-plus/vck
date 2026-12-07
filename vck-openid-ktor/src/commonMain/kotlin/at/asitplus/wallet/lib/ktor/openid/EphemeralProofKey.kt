package at.asitplus.wallet.lib.ktor.openid

import at.asitplus.catching
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.oidvci.ProofKeySupplier
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

// TODO(Signum 4 migration): temporary. The default proof creator used to build an ephemeral key eagerly, which
//  suspends now, so the key is created on first use. Pending a decision, see SIGNUM4_MIGRATION_PLAN.md, Findings.

/** Supplies one ephemeral key, created on first use, then reused. */
internal fun ephemeralProofKeySupplier(): ProofKeySupplier {
    val mutex = Mutex()
    var keyMaterial: KeyMaterial? = null
    return ProofKeySupplier {
        catching { mutex.withLock { keyMaterial ?: EphemeralKeyWithoutCert().also { keyMaterial = it } } }
    }
}
