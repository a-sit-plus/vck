// DRAFT, not compiled yet: see docs/examples-draft/README.md
package examples.docs

fun registerLongfellow() {
    // --8<-- [start:zkp-register-longfellow]
    IsoMdocZkBackendRegistry.Default.register(LongfellowBackend()).fold(
        onSuccess = { Napier.i { "Longfellow ZK backend registered" } },
        onFailure = { Napier.e(it) { "Registration failed" } },
    )
    // --8<-- [end:zkp-register-longfellow]
}
