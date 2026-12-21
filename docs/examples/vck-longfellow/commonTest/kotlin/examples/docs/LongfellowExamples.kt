package examples.docs

import at.asitplus.wallet.lib.zk.iso.IsoMdocZkBackendRegistry
import at.asitplus.wallet.lib.zk.iso.LongfellowBackend
import de.infix.testBalloon.framework.core.testSuite
import io.github.aakira.napier.Napier
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe

suspend fun registerLongfellow() {
    // --8<-- [start:zkp-register-longfellow]
    IsoMdocZkBackendRegistry.Default.register(LongfellowBackend()).fold(
        onSuccess = { Napier.i { "Longfellow ZK backend registered" } },
        onFailure = { Napier.e(it) { "Registration failed" } },
    )
    // --8<-- [end:zkp-register-longfellow]
}

val LongfellowExamples by testSuite {

    test("the default registry generates proofs with Longfellow once it is registered") {
        registerLongfellow()

        IsoMdocZkBackendRegistry.Default.backends.map { it::class }.apply {
            this shouldContain LongfellowBackend::class
            count { it == LongfellowBackend::class } shouldBe 1
        }
    }
}
