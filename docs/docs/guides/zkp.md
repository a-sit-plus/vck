# Zero-Knowledge Proofs

A wallet can present an ISO mdoc as a zero-knowledge proof: it proves statements about the credential without handing
over the issuer's signature. VC-K defines the backend interface; `vck-longfellow` implements it with
[Longfellow ZK](https://github.com/longfellow-zk/longfellow-zk).
{ .vck-lead }

!!! warning "Proving only"

    Verifying ISO mdoc zero-knowledge proofs is not implemented yet: zero-knowledge mdoc presentations are validated
    like plain mdocs, and their proofs are not verified.

## Register the Longfellow Backend

Add the artifact `at.asitplus.wallet:vck-longfellow` to the wallet. Then register the backend with
`IsoMdocZkBackendRegistry`, usually with the default registry, to generate `IsoMdocZkProof`s and `ZkDocument`s:

```kotlin
--8<-- "docs/LongfellowExamples.kt:zkp-register-longfellow"
```
