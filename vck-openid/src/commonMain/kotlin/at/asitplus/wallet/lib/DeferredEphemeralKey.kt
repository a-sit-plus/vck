package at.asitplus.wallet.lib

import at.asitplus.KmmResult
import at.asitplus.catching
import at.asitplus.signum.indispensable.josef.JweDecrypted
import at.asitplus.signum.indispensable.josef.JweEncrypted
import at.asitplus.signum.indispensable.josef.JwsCompact
import at.asitplus.wallet.lib.agent.KeyMaterial
import at.asitplus.wallet.lib.jws.DecryptJwe
import at.asitplus.wallet.lib.jws.DecryptJweFun
import at.asitplus.wallet.lib.jws.JwsHeaderCertOrJwk
import at.asitplus.wallet.lib.jws.JwsHeaderIdentifierFun
import at.asitplus.wallet.lib.jws.JwsHeaderRfc7515
import at.asitplus.wallet.lib.jws.SignJwt
import at.asitplus.wallet.lib.jws.SignJwtFun
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.KSerializer

// TODO(Signum 4 migration): temporary. Constructor defaults used to build an ephemeral key eagerly, which suspends
//  now. These keep such defaults by creating the key on first use. Pending a decision, see SIGNUM4_MIGRATION_PLAN.md,
//  Findings.

/** Key material created by [create] on first use, then reused, for defaults that used to build an ephemeral key. */
internal class DeferredKeyMaterial(private val create: suspend () -> KeyMaterial) {
    private val mutex = Mutex()
    private var keyMaterial: KeyMaterial? = null

    suspend fun get(): KeyMaterial = mutex.withLock { keyMaterial ?: create().also { keyMaterial = it } }
}

/** [SignJwt] with a [JwsHeaderRfc7515] and key material created by [createKey] on first use. */
internal class DeferredKeySignJwt<P : Any>(
    private val headerIdentifier: JwsHeaderIdentifierFun = JwsHeaderCertOrJwk(),
    createKey: suspend () -> KeyMaterial,
) : SignJwtFun<JwsHeaderRfc7515, P> {
    private val key = DeferredKeyMaterial(createKey)

    override suspend fun invoke(
        type: String?,
        payload: P,
        serializer: KSerializer<P>,
    ): KmmResult<JwsCompact<JwsHeaderRfc7515, P>> = catching {
        SignJwt<P>(key.get(), headerIdentifier)(type, payload, serializer).getOrThrow()
    }
}

/** [DecryptJwe] with key material created by [createKey] on first use. */
internal class DeferredKeyDecryptJwe(createKey: suspend () -> KeyMaterial) : DecryptJweFun {
    private val key = DeferredKeyMaterial(createKey)

    override suspend fun invoke(jweObject: JweEncrypted): KmmResult<JweDecrypted<String>> = catching {
        DecryptJwe(key.get())(jweObject).getOrThrow()
    }
}
