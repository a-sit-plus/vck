package examples.docs.legacy

import at.asitplus.wallet.lib.RemoteResourceRetrieverFunction
import at.asitplus.wallet.lib.RemoteResourceRetrieverInput
import at.asitplus.wallet.lib.agent.IsoDeviceRetrievalQueryMatchingResult
import at.asitplus.wallet.lib.agent.validation.vcJws.VcJwsTimelinessValidator
import de.infix.testBalloon.framework.core.testSuite
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldBeNull

/**
 * Guards against this build resolving the in-tree VC-K instead of the released 9.0.0. `RemoteResourceRetrieverFunction`,
 * `RemoteResourceRetrieverInput`, `IsoDeviceRetrievalQueryMatchingResult` and `VcJwsTimelinessValidator` do not exist
 * in 10.0, not even as deprecated aliases, so this file only compiles against the legacy artefacts. Never weaken it.
 */
val LegacyGuardTest by testSuite {
    test("The legacy API is resolved") {
        val retriever: RemoteResourceRetrieverFunction = { null }
        val legacyOnly = listOf(IsoDeviceRetrievalQueryMatchingResult::class, VcJwsTimelinessValidator::class)

        val retrieved = retriever(RemoteResourceRetrieverInput(url = "https://example.com"))

        retrieved.shouldBeNull()
        legacyOnly shouldHaveSize 2
    }
}
