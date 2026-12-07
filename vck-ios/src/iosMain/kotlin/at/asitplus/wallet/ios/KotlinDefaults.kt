@file:OptIn(kotlin.experimental.ExperimentalObjCName::class)

package at.asitplus.wallet.ios

import at.asitplus.wallet.lib.agent.EphemeralKeyWithSelfSignedCert
import at.asitplus.wallet.lib.agent.EphemeralKeyWithoutCert
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.utils.DefaultMapStore
import at.asitplus.wallet.lib.utils.MapStore
import kotlinx.coroutines.runBlocking
import kotlin.native.ObjCName
import kotlin.time.Duration.Companion.seconds

/**
 * Building blocks that several Kotlin constructors use as defaults, and that Swift can not create with Kotlin's default
 * values: their constructors take a `Duration` (raw `Int64` bits in Swift), a suspending configuration of Signum's
 * `Signer.Ephemeral`, or random identifiers. Each access returns a new instance, as each Kotlin default does. Swift
 * uses the enum `KotlinDefaults` of the target `VckIosSwift`.
 */
@ObjCName(swiftName = "KotlinDefaultsBridge")
object KotlinDefaults {
    /**
     * A new in-memory store with Kotlin's default lifetime of entries, e.g. for `walletNonceMapStore` of
     * `OpenId4VpHolder` or `stateToCodeStore` of `OAuth2Client`.
     */
    val mapStore: MapStore<Any, Any> get() = DefaultMapStore()

    /** A new in-memory store whose entries expire after [lifetimeSeconds]. */
    @Throws(IllegalArgumentException::class)
    fun mapStore(lifetimeSeconds: Double): MapStore<Any, Any> = DefaultMapStore(lifetime = lifetimeSeconds.seconds)

    /** A new ephemeral P-256 key without certificate, e.g. for DPoP or a `JwtProofCreator`. */
    val ephemeralKey: KeyMaterial get() = runBlocking { EphemeralKeyWithoutCert() }

    /** A new ephemeral P-256 key with a self-signed certificate, e.g. to sign pushed authorization requests. */
    val ephemeralKeyWithSelfSignedCert: KeyMaterial get() = runBlocking { EphemeralKeyWithSelfSignedCert() }
}
